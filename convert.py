"""从标准输入读取 AdGuard DNS filter，仅转换域名规则。"""
import re
import sys
from collections import defaultdict
from ipaddress import AddressValueError, IPv4Address
from pathlib import Path


def host_rules(mask):
    match = re.fullmatch(r"(\|\||\|)?([a-zA-Z0-9_.*-]+)(\^\|?|\|)?", mask)
    if not match:
        return []
    anchor, host, end = match.groups()
    literal = "*" not in host
    if literal and anchor == "||" and end:
        # IPv4 字面量只匹配目标主机本身，避免按域名后缀匹配。
        if host[-1].isdigit():
            try:
                IPv4Address(host)
            except AddressValueError:
                pass
            else:
                return [f"DOMAIN,{host}"]
        return [f"DOMAIN-SUFFIX,{host}"]
    if literal and anchor == "|" and end:
        return [f"DOMAIN,{host}"]
    if literal and not anchor and not end and not host.startswith("."):
        # 裸域名按精确匹配处理，无效域名片段使用 Adblock 的子串语义。
        if re.fullmatch(r"[a-zA-Z0-9_](?:[a-zA-Z0-9_-]*[a-zA-Z0-9_])?"
                        r"(?:\.[a-zA-Z0-9_](?:[a-zA-Z0-9_-]*[a-zA-Z0-9_])?)*", host):
            return [f"DOMAIN,{host}"]
        return [f"DOMAIN-KEYWORD,{host}"]

    pattern = host if end else host + "*"
    if anchor == "||":
        # Surge 的 * 可跨越点号，已有前导 * 时足以覆盖子域名。
        patterns = [pattern] if pattern.startswith("*") else [pattern, "*." + pattern]
    else:
        patterns = [pattern if anchor else "*" + pattern]
    return ["DOMAIN-WILDCARD," + re.sub(r"\*+", "*", p) for p in patterns]


def optimize_block(entries):
    # 保留普通规则的顺序，组内也沿用原始通配符顺序。
    output = []
    remaining = set()
    groups = defaultdict(list)
    pending = []
    keywords = set()
    for rule in sorted(entries):
        if not rule.startswith("DOMAIN-WILDCARD,"):
            output.append(rule)
            continue

        pattern = rule.split(",", 1)[1]
        remaining.add(pattern)
        # 最后一个 * 所在的标签可能只固定了一部分，必须整个跳过。
        suffix = pattern.rsplit("*", 1)[-1].partition(".")[2]
        if re.fullmatch(r"[a-zA-Z0-9_-]+(?:\.[a-zA-Z0-9_-]+)+", suffix):
            groups["DOMAIN-SUFFIX", suffix].append(pattern)
            continue

        keyword = max((part.strip(".") for part in pattern.split("*")), key=len)
        if keyword:
            keywords.add(keyword)
            pending.append(pattern)
        else:
            remaining.remove(pattern)
            output.append(rule)

    # 较短的必要子串可覆盖包含它的关键词。多个候选同时命中时优先选最长的。
    keys = []
    for key in sorted(keywords, key=lambda k: (len(k), k)):
        if not any(short in key for short in keys):
            keys.append(key)
    keys.sort(key=lambda k: (-len(k), k))
    for pattern in pending:
        key = next(k for k in keys if k in pattern)
        groups["DOMAIN-KEYWORD", key].append(pattern)

    for (kind, value), patterns in sorted(groups.items(), reverse=True):
        for pattern in patterns:
            required = pattern.endswith("." + value) if kind == "DOMAIN-SUFFIX" else value in pattern
            if not required or pattern not in remaining:
                raise ValueError(f"无效或重复的通配符分组 {kind},{value} / {pattern}")
            remaining.remove(pattern)
        condition = ",".join(f"(DOMAIN-WILDCARD,{p})" for p in patterns)
        if len(patterns) > 1:
            condition = f"(OR,({condition}))"
        output.append(f"AND,(({kind},{value}),{condition})")
    if remaining:
        raise ValueError("通配符分组后丢失规则")
    return output


def convert(lines):
    rules = {line.strip() for line in lines}
    rules = {rule for rule in rules if rule and not rule.startswith(("!", "#"))}
    # $badfilter 按原文禁用对应规则，与两者出现的顺序无关。
    disabled = {rule.removesuffix("$badfilter") for rule in rules if rule.endswith("$badfilter")}
    groups = {"allow": set(), "block-important": set(), "block": set()}
    skipped = 0
    for rule in rules - disabled:
        if rule.endswith("$badfilter"):
            continue
        if rule.startswith("@@"):
            group = "allow"
            mask = rule[2:]
        elif rule.endswith("$important"):
            group = "block-important"
            mask = rule.removesuffix("$important")
        else:
            group = "block"
            mask = rule

        # URL、正则及其他修饰符不转为域名规则，以免扩大匹配范围。
        entries = host_rules(mask)
        if entries:
            groups[group].update(entries)
        else:
            skipped += 1

    if not groups["block"]:
        raise ValueError("输入中没有可转换的普通屏蔽规则")
    for name, entries in groups.items():
        groups[name] = optimize_block(entries) if name == "block" else sorted(entries)
    for name, rules in groups.items():
        path = Path(__file__).with_name(f"{name}.list")
        path.write_text("".join(rule + "\n" for rule in rules), encoding="utf-8")
    print(f"跳过 {skipped} 条不支持的规则", file=sys.stderr)


if __name__ == "__main__":
    convert(sys.stdin)
