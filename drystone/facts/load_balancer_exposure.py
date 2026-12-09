"""Phase 2 facts for regional Application, Network and Classic Load Balancers."""

from collections.abc import Mapping
from functools import partial
from itertools import product

from drystone.core.evidence import CollectionStatus
from drystone.facts.network_paths import evaluate_interface_pairs, routing
from drystone.facts.network_paths.endpoints import (
    ENIS,
    Endpoint,
    _attribution,
    arn_parts,
    group_ids,
    records,
    text,
)
from drystone.facts.network_paths.layers import evaluate_address_pair
from drystone.facts.network_paths.ports import bounds, union
from drystone.facts.segmentation_services import observation

V2 = "elbv2/load_balancers"
CLASSIC = "elb/load_balancers"
BALANCER_KEYS = (V2, CLASSIC)
_TRANSPORT = {
    "HTTP": (6,),
    "HTTPS": (6,),
    "SSL": (6,),
    "TLS": (6,),
    "TCP": (6,),
    "UDP": (17,),
    "TCP_UDP": (6, 17),
    "QUIC": (17,),
    "TCP_QUIC": (6, 17),
}
_OBSOLETE = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"}
_MODERN = {"TLSv1.2", "TLSv1.3"}


def _get(row, key):
    return row.get(key) if isinstance(row, Mapping) else None


def listings(view, region, key):
    saved = view.get((key, region))
    if not saved or saved[0].status is not CollectionStatus.collected:
        return None
    rows = records(saved[0].data)
    identity = "LoadBalancerArn" if key == V2 else "LoadBalancerName"
    if rows is None or any(not text(row.get(identity)) for row in rows):
        return None
    return rows if len({row[identity] for row in rows}) == len(rows) else None


def _children(row, member):
    return records(row.get(member)) if row.get(f"{member}Status") == "collected" else None


def _balancers(view, region):
    for key in BALANCER_KEYS:
        for row in sorted(listings(view, region, key) or (), key=lambda row: _id(row, key)):
            yield key, row


def _id(row, key):
    return row["LoadBalancerArn" if key == V2 else "LoadBalancerName"]


def _listeners(row, key):
    if key == V2:
        return _children(row, "Listeners")
    descriptions = records(row.get("ListenerDescriptions"))
    if descriptions is None or any(
        not isinstance(item.get("Listener"), Mapping) for item in descriptions
    ):
        return None
    return [
        dict(
            item["Listener"],
            PolicyNames=item.get("PolicyNames"),
            Port=item["Listener"].get("LoadBalancerPort"),
        )
        for item in descriptions
    ]


def _listener_id(listener):
    return (
        text(listener.get("ListenerArn"))
        or f"{text(listener.get('Protocol'))}:{listener.get('Port')}"
    )


def _names(value):
    return (
        tuple(value) if isinstance(value, (tuple, list)) and all(text(v) for v in value) else None
    )


def _interface_identity(eni, region):
    identity, _ = _attribution(eni, region)
    return identity[1] if identity and identity[0] == "elasticloadbalancing" else ""


def _short_id(key, row, region):
    identifier = _id(row, key)
    if key == CLASSIC:
        return identifier
    parts = arn_parts(identifier)
    if (
        parts
        and parts[:2] == ("elasticloadbalancing", region)
        and parts[3].startswith("loadbalancer/")
    ):
        return parts[3].removeprefix("loadbalancer/")
    return ""


def identified_balancers(view, region):
    return {
        identifier
        for key, row in _balancers(view, region)
        if (identifier := _short_id(key, row, region))
    }


def _front_interfaces(row, key, region, enis, vpc):
    short = _short_id(key, row, region)
    subnets = (
        _names(row.get("Subnets"))
        if key == CLASSIC
        else _names(
            tuple(zone.get("SubnetId") for zone in records(row.get("AvailabilityZones")) or ())
        )
    )
    groups = _names(row.get("SecurityGroups", () if row.get("Type") == "network" else None))
    if not (short and vpc and subnets) or groups is None:
        return (), False
    result = []
    for identifier, eni in enis:
        if (
            eni.get("VpcId") != vpc
            or eni.get("SubnetId") not in subnets
            or _interface_identity(eni, region) != short
            or group_ids(records(eni.get("Groups"))) != frozenset(groups)
            or (not groups and row.get("Type") != "network")
        ):
            continue
        # Some ELB ENIs use the generic type. The saved NLB identity confirms
        # the same group-less exemption as an explicitly typed NLB interface.
        if row.get("Type") == "network":
            eni = dict(eni, InterfaceType="network_load_balancer")
        result.append((identifier, eni))
    return tuple(result), set(subnets) == {eni["SubnetId"] for _, eni in result}


def _managed_ipv4(_eni, _address):
    # Scheme proves service-managed public addressing; don't invent a public IP
    # or consult DNS. EC2 need not expose the ELB node's public IPv4 mapping.
    return None, None


_front_evaluate = partial(
    evaluate_address_pair, internet_route=partial(routing.internet, ipv4_address=_managed_ipv4)
)


def _port(value):
    return value if bounds(value, value) is not None and value > 0 else None


def _summary(statuses):
    return (
        "reachable"
        if "reachable" in statuses
        else "unknown"
        if "unknown" in statuses
        else "unreachable"
    )


def _leg(evidence, region, pairs, protocols, port, *, front=False):
    paths, refs = [], {(ENIS, region)}
    if not (pairs and protocols and port):
        return "unknown", paths, refs
    for protocol in protocols:
        result = evaluate_interface_pairs(
            evidence,
            Endpoint("" if front else region, "internet" if front else "ec2", ""),
            Endpoint(region, "ec2", ""),
            pairs,
            protocol,
            port,
            **({"evaluate": _front_evaluate} if front else {}),
        )
        paths.extend(
            dict(path, protocol="tcp" if protocol == 6 else "udp") for path in result["paths"]
        )
        refs.update(result["evidence_refs"])
    return _summary([path["verdict"] for path in paths]), paths, refs


def _target_interfaces(enis, identifier, kind, vpc, region):
    candidates = [(name, eni) for name, eni in enis if vpc and eni.get("VpcId") == vpc]
    if kind == "instance":
        instances = [
            (name, eni)
            for name, eni in candidates
            if (_attribution(eni, region)[0] or ())[:2] == ("ec2", identifier)
        ]
        # Instance targets use the primary interface. An arbitrary secondary ENI
        # does not prove access; the archive may not identify the primary one.
        primary = [
            pair for pair in instances if _get(pair[1].get("Attachment"), "DeviceIndex") == 0
        ]
        if len(primary or instances) == 1:
            yield (primary or instances)[0]
        return
    if kind == "ip" and (address := routing.ip(identifier)):
        for name, eni in candidates:
            member, collection = (
                ("PrivateIpAddress", "PrivateIpAddresses")
                if address.version == 4
                else ("Ipv6Address", "Ipv6Addresses")
            )
            if any(
                routing.ip(row.get(member)) == address
                for row in (eni, *(records(eni.get(collection)) or ()))
            ):
                # A registered IP is not interchangeable with another address on the same ENI.
                selected = {
                    k: v
                    for k, v in eni.items()
                    if k
                    not in {
                        "PrivateIpAddress",
                        "PrivateIpAddresses",
                        "Ipv6Address",
                        "Ipv6Addresses",
                    }
                }
                yield name, dict(selected, **{member: identifier})


def _forward_groups(actions):
    if actions is None:
        return None
    groups = set()
    for action in actions:
        kind = text(action.get("Type"))
        if not kind:
            return None
        if kind != "forward":
            continue
        config = action.get("ForwardConfig")
        if config is not None:
            weighted = records(_get(config, "TargetGroups"))
            if (
                weighted is None
                or not weighted
                or any(not text(group.get("TargetGroupArn")) for group in weighted)
            ):
                return None
            groups.update(group["TargetGroupArn"] for group in weighted if group.get("Weight") != 0)
        elif identifier := text(action.get("TargetGroupArn")):
            groups.add(identifier)
        else:
            return None
    return groups


def _targets(row, key, listener):
    """Return configured target tuples plus whether independent target evidence is missing."""
    if key == CLASSIC:
        instances = records(row.get("Instances"))
        port, proto = listener.get("InstancePort"), text(listener.get("InstanceProtocol"))
        return [
            ("", text(i.get("InstanceId")), "instance", row.get("VPCId"), port, proto, "")
            for i in instances or ()
        ], instances is None
    groups = _children(row, "TargetGroups")
    indexed = {text(group.get("TargetGroupArn")): group for group in groups or ()}
    forward = _forward_groups(records(listener.get("DefaultActions")))
    unknown = forward is None
    if groups is not None and (len(indexed) != len(groups) or "" in indexed):
        indexed = {}
        unknown = True
    forward = forward or set()
    if row.get("Type") == "application":
        rules = _children(listener, "Rules")
        unknown |= rules is None
        for rule in rules or ():
            added = _forward_groups(records(rule.get("Actions")))
            if added is None:
                unknown = True
            else:
                forward.update(added)
    targets = []
    for arn in sorted(forward):
        group = indexed.get(arn)
        members = _children(group, "Targets") if group else None
        if members is None:
            unknown = True
            continue
        for member in members:
            target = member.get("Target")
            identifier = text(_get(target, "Id"))
            if not identifier:
                unknown = True
                continue
            targets.append(
                (
                    arn,
                    identifier,
                    text(group.get("TargetType")),
                    text(group.get("VpcId")),
                    _get(target, "Port") if "Port" in target else group.get("Port"),
                    text(group.get("Protocol")),
                    text(target.get("AvailabilityZone")),
                )
            )
    return targets, unknown


def _path_protocols(paths):
    return {
        (path["destination"], path["protocol"]) for path in paths if path["verdict"] == "reachable"
    }


def exposure_rows(view, evidence, region, enis, *, targets):
    enis = tuple(sorted((enis or {}).items()))
    for key, row in _balancers(view, region):
        identifier = _id(row, key)
        vpc = text(row.get("VpcId" if key == V2 else "VPCId"))
        scheme = text(row.get("Scheme"))
        public = True if scheme == "internet-facing" else False if scheme == "internal" else None
        refs = {(key, region), (ENIS, region)}
        interfaces, complete = _front_interfaces(row, key, region, enis, vpc)
        front = interfaces
        listeners = _listeners(row, key)
        if row.get("IpAddressType") == "dualstack-without-public-ipv4":
            front = tuple(
                (
                    name,
                    {
                        k: v
                        for k, v in eni.items()
                        if k not in ("PrivateIpAddress", "PrivateIpAddresses")
                    },
                )
                for name, eni in interfaces
            )
        details, allowed = [], {}
        for listener in sorted(listeners or (), key=_listener_id):
            proto = text(listener.get("Protocol"))
            port = _port(listener.get("Port"))
            first, paths, leg_refs = (
                ("unreachable", [], set()) if public is False else ("unknown", [], set())
            )
            if public is True and _get(row.get("State"), "Code") in (
                None,
                "active",
                "active_impaired",
            ):
                first, paths, leg_refs = _leg(
                    evidence,
                    region,
                    tuple(product((("internet", None),), front)),
                    _TRANSPORT.get(proto, ()),
                    port,
                    front=True,
                )
                if not complete and first == "unreachable":
                    first = "unknown"
            detail = dict(
                id=_listener_id(listener),
                protocol=proto,
                port=port,
                verdict=first,
                paths=paths,
                refs=tuple(sorted(leg_refs | {(key, region)})),
                targets=[],
                outcome="",
            )
            refs.update(leg_refs)
            details.append(detail)
            proven = _path_protocols(paths)
            front_states = {
                (path["destination"], path["protocol"]): path["verdict"] for path in paths
            }
            for protocol in sorted({p for _, p in proven}):
                allowed[protocol] = union(allowed.get(protocol, ()), ((port, port),))
            if not targets:
                continue
            registered, gap = _targets(row, key, listener)
            gap |= bool(registered) and not complete
            for group, target, kind, target_vpc, raw_port, transport, zone in sorted(
                set(registered), key=lambda values: tuple(map(str, values))
            ):
                target_port = _port(raw_port)
                endpoints = _target_interfaces(enis, target, kind, target_vpc, region)
                second, legs, target_refs = _leg(
                    evidence,
                    region,
                    tuple(product(interfaces, endpoints)),
                    _TRANSPORT.get(transport, ()),
                    target_port,
                )
                refs.update(target_refs)
                effective = any(
                    (leg["source"], leg["protocol"]) in proven and leg["verdict"] == "reachable"
                    for leg in legs
                )
                detail["targets"].append(
                    dict(
                        id=target,
                        group=group,
                        port=target_port,
                        protocol=transport,
                        zone=zone,
                        verdict=second,
                        paths=legs,
                        effective=effective,
                        refs=tuple(sorted(target_refs | {(key, region)})),
                    )
                )
                # A backend path from a different node does not prove a two-leg path.
                gap |= second == "unknown" or any(
                    (
                        leg["verdict"] != "unreachable"
                        and front_states.get((leg["source"], leg["protocol"])) == "unknown"
                    )
                    or (leg["verdict"] == "unknown" and (leg["source"], leg["protocol"]) in proven)
                    for leg in legs
                )
            detail["target_gap"] = gap
            if first == "reachable":
                detail["outcome"] = (
                    "targets_reachable"
                    if any(target["effective"] for target in detail["targets"])
                    else "targets_unknown"
                    if gap
                    else "targets_not_reachable"
                )
        yield observation(
            "load_balancer",
            region,
            vpc,
            refs,
            resource=identifier,
            resource_kind="edge",
            public=public,
            dns=text(row.get("DNSName")),
            balancer_type="classic" if key == CLASSIC else text(row.get("Type")),
            allowed=dict(sorted(allowed.items())),
            exposure="effective" if allowed else "none" if public is False else "apparent",
            listeners=details,
            listeners_known=listeners is not None,
        )


def _classic_policy(row, listener):
    names = _names(listener.get("PolicyNames")) or ()
    policies = [
        p
        for p in _children(row, "Policies") or ()
        if p.get("PolicyName") in names and p.get("PolicyTypeName") == "SSLNegotiationPolicyType"
    ]
    if len(policies) != 1:
        return names, (), ()
    (policy,) = policies
    name = policy["PolicyName"]
    attrs = records(policy.get("PolicyAttributeDescriptions")) or ()
    if not any(text(attr.get("AttributeName")).startswith("Protocol-") for attr in attrs):
        references = {
            text(a.get("AttributeValue"))
            for a in attrs
            if a.get("AttributeName") == "Reference-Security-Policy"
        } - {""}
        descriptions = [
            p
            for p in _children(policy, "Reference") or ()
            if len(references) == 1
            and p.get("PolicyName") in references
            and p.get("PolicyTypeName") == "SSLNegotiationPolicyType"
        ]
        if len(descriptions) == 1:
            attrs = records(descriptions[0].get("PolicyAttributeDescriptions")) or ()
    enabled = {
        text(attr.get("AttributeName")) for attr in attrs if attr.get("AttributeValue") == "true"
    }
    protocols = {attr.removeprefix("Protocol-") for attr in enabled if attr.startswith("Protocol-")}
    return (
        (name,),
        protocols,
        enabled - {"", "Server-Defined-Cipher-Order"} - {f"Protocol-{p}" for p in protocols},
    )


def _v2_policy(listener):
    name = text(listener.get("SslPolicy"))
    policies = [p for p in _children(listener, "Policy") or () if p.get("Name") == name and name]
    if len(policies) != 1:
        return (name,) if name else (), (), ()
    (policy,) = policies
    return (
        (name,),
        _names(policy.get("SslProtocols")) or (),
        tuple(
            text(cipher.get("Name"))
            for cipher in records(policy.get("Ciphers")) or ()
            if text(cipher.get("Name"))
        ),
    )


def _certificate_arns(listener):
    arns = {
        text(cert.get("CertificateArn"))
        for member in ("Certificates", "ListenerCertificates")
        for cert in records(listener.get(member)) or ()
    }
    arns.add(text(listener.get("SSLCertificateId")))
    return tuple(sorted(arns - {""}))


def listener_certificate_references(view, region):
    for key, row in _balancers(view, region):
        for listener in _listeners(row, key) or ():
            resource = (
                text(listener.get("ListenerArn")) or f"{_id(row, key)}/{_listener_id(listener)}"
            )
            for arn in _certificate_arns(listener):
                yield arn, (key, region), resource


def tls_rows(view, region):
    for key, row in _balancers(view, region):
        identifier = _id(row, key)
        listeners = _listeners(row, key)
        if listeners is None:
            yield observation("tls_gap", region, "", ((key, region),), resource=identifier)
        for listener in sorted(listeners or (), key=_listener_id):
            protocol = text(listener.get("Protocol"))
            if protocol not in {"HTTPS", "TLS", "SSL"}:
                continue
            policies, protocols, ciphers = (
                _classic_policy(row, listener) if key == CLASSIC else _v2_policy(listener)
            )
            obsolete = _OBSOLETE.intersection(protocols)
            status = (
                "obsolete"
                if obsolete
                else "modern"
                if protocols and set(protocols) <= _MODERN
                else "unknown"
            )
            yield observation(
                "listener_tls",
                region,
                "",
                ((key, region),),
                resource=identifier,
                listener=_listener_id(listener),
                protocol=protocol,
                port=_port(listener.get("Port")),
                policies=tuple(sorted(policies)),
                protocols=tuple(sorted(set(protocols))),
                ciphers=tuple(sorted(set(ciphers))),
                obsolete=tuple(sorted(obsolete)),
                status=status,
                certificates=_certificate_arns(listener),
                certificates_gap=key == V2 and _children(listener, "ListenerCertificates") is None,
            )
