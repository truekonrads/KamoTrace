"""Work out from an AWS WAF web ACL which addresses it can let through.

The answer is never too small. A condition on anything but the caller's address, such as a country,
a header or a request rate, may or may not hold, so it cannot shut an address out for certain. A
statement therefore gives two sets of addresses: those it always matches and those it may match.
"""
from functools import partial

from . import addresses



def collect(web_acl, fetch, cache=None):
    """A web ACL with the IP sets and rule groups that it uses.

    fetch(operation, key, **parameters) returns the answer at the key, or None if the call failed.
    A part that could not be read is kept as None. Pass one cache for calls in the same region.
    """
    cache = {} if cache is None else cache
    found = {"web_acl": web_acl, "ip_sets": {}, "rule_groups": {}}

    def read(kind, arn):
        if arn not in cache:
            if kind == "rule_groups":
                cache[arn] = fetch("get_rule_group", "RuleGroup", ARN=arn)
            else:
                # arn:aws:wafv2:REGION:ACCOUNT:regional/ipset/NAME/ID, or global/... for CloudFront.
                scope, _, name, identifier = arn.split(":", 5)[5].split("/")
                cache[arn] = fetch("get_ip_set", "IPSet", Name=name, Id=identifier,
                                   Scope="CLOUDFRONT" if scope == "global" else "REGIONAL")
        found[kind][arn] = cache[arn]
        return cache[arn]

    waiting = [rule["Statement"] for rule in rules_of(web_acl)]
    while waiting:
        statement = waiting.pop()
        waiting.extend(parts(statement))
        if "RuleGroupReferenceStatement" in statement:
            group = read("rule_groups", statement["RuleGroupReferenceStatement"]["ARN"])
            waiting.extend(rule["Statement"] for rule in (group or {}).get("Rules", []))
        if "IPSetReferenceStatement" in statement:
            read("ip_sets", statement["IPSetReferenceStatement"]["ARN"])
    return found


def parts(statement):
    """The statements directly inside this one."""
    found = []
    for name in ("AndStatement", "OrStatement"):
        found += statement.get(name, {}).get("Statements", [])
    if "NotStatement" in statement:
        found.append(statement["NotStatement"]["Statement"])
    for name in ("RateBasedStatement", "ManagedRuleGroupStatement"):
        if "ScopeDownStatement" in statement.get(name, {}):
            found.append(statement[name]["ScopeDownStatement"])
    return found


def rules_of(web_acl):
    """All rules in the order that AWS WAF applies them. Firewall Manager's come first and last."""
    def ordered(rules):
        return sorted(rules or [], key=lambda rule: rule["Priority"])

    def managed(key):
        return [{**group, "Statement": group["FirewallManagerStatement"]}
                for group in ordered(web_acl.get(key))]

    return [*managed("PreProcessFirewallManagerRuleGroups"), *ordered(web_acl.get("Rules")),
            *managed("PostProcessFirewallManagerRuleGroups")]


def evaluate(collected):
    """Which addresses can get through, whether every part could be read, and whether it blocks.

    "blocks" is False for a web ACL that only counts or allows requests.
    """
    state = {"pending": addresses.EVERYBODY, "admitted": addresses.NOBODY, "complete": True, "blocks": False}

    def matches(statement):
        """The addresses that a statement always matches, and those that it may match."""
        if "IPSetReferenceStatement" in statement:
            reference = statement["IPSetReferenceStatement"]
            ip_set = collected["ip_sets"].get(reference["ARN"])
            if ip_set is None:
                state["complete"] = False
            elif not reference.get("IPSetForwardedIPConfig"):
                exact = addresses.of(ip_set["Addresses"])
                return exact, exact
            # A caller can write any address in a header.
            return addresses.NOBODY, addresses.EVERYBODY
        if "NotStatement" in statement:
            always, maybe = matches(statement["NotStatement"]["Statement"])
            return addresses.complement(maybe), addresses.complement(always)
        if "OrStatement" in statement:
            inner = [matches(part) for part in parts(statement)]
            return tuple(addresses.union(*sets) for sets in zip(*inner))
        if "AndStatement" in statement:
            always = maybe = addresses.EVERYBODY
            for part in parts(statement):
                part_always, part_maybe = matches(part)
                always = addresses.intersection(always, part_always)
                maybe = addresses.intersection(maybe, part_maybe)
            return always, maybe
        maybe = addresses.EVERYBODY
        for part in parts(statement):  # The scope of a rate limit.
            maybe = matches(part)[1]
        return addresses.NOBODY, maybe

    def act(action, match):
        if action not in ("Allow", "Block"):
            # A CAPTCHA or challenge lets a request continue with a valid token. An action that is
            # new to this code may do so too.
            state["blocks"] |= action != "Count"
            return
        always, maybe = match()
        if action == "Allow":
            state["admitted"] = addresses.union(
                state["admitted"], addresses.intersection(state["pending"], maybe))
        else:
            state["blocks"] = True
        state["pending"] = addresses.intersection(state["pending"], addresses.complement(always))

    def group(statement, override):
        if "Count" in override:
            return
        reference = statement.get("RuleGroupReferenceStatement") or statement["ManagedRuleGroupStatement"]
        overrides = {item["Name"]: name_of(item["ActionToUse"]) for item in reference.get("RuleActionOverrides", [])}
        overrides |= {item["Name"]: "Count" for item in reference.get("ExcludedRules", [])}
        if "ManagedRuleGroupStatement" in statement:
            state["blocks"] = True
            # AWS's own groups block and count. The rules of other sellers are not visible.
            if reference["VendorName"] != "AWS" or "Allow" in overrides.values():
                maybe = addresses.EVERYBODY
                for part in parts(statement):
                    maybe = matches(part)[1]
                act("Allow", lambda: (addresses.NOBODY, maybe))
            return
        found = collected["rule_groups"].get(reference["ARN"])
        if found is None:
            state["complete"] = False
            state["blocks"] = True
            act("Allow", lambda: (addresses.NOBODY, addresses.EVERYBODY))
            return
        for rule in sorted(found.get("Rules", []), key=lambda rule: rule["Priority"]):
            act(overrides.get(rule["Name"]) or name_of(rule["Action"]), partial(matches, rule["Statement"]))

    web_acl = collected["web_acl"]
    for rule in rules_of(web_acl):
        statement = rule["Statement"]
        if "RuleGroupReferenceStatement" in statement or "ManagedRuleGroupStatement" in statement:
            group(statement, rule.get("OverrideAction", {}))
        else:
            act(name_of(rule["Action"]), partial(matches, statement))
    act(name_of(web_acl["DefaultAction"]), lambda: (addresses.EVERYBODY, addresses.EVERYBODY))
    return {"admitted": state["admitted"], "complete": state["complete"], "blocks": state["blocks"]}


def name_of(action):
    return next(iter(action))
