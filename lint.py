#!/usr/bin/env python3
"""小火箭配置排序门禁（2026-11-16 用户令设置）。

用法: lint.py <conf文件> [更多conf...]
任一文件违规 -> 逐条打印并 exit 1；全部通过 -> 打印 LINT-OK 并 exit 0。

检查项（小火箭自上而下、首命中即生效）：
1. FINAL 必须是 [Rule] 段的最后一条规则，其后不许再有任何规则。
2. GEOIP 这类按 IP 的宽泛兜底必须排在所有域名类规则（DOMAIN / DOMAIN-SUFFIX /
   DOMAIN-KEYWORD / USER-AGENT）之后——否则域名解析出的 IP 会先命中它，
   下面的域名规则永远轮不上（2026-11-16 中国直连压住黄果播放域名实例）。
3. 不许有完全重复的规则行。
5. 例外优先：DIRECT 的域名规则必须排在所有 IP-CIDR 规则之前（IP-CIDR 按
   解析出的 IP 命中，排在后面会把例外吞掉）；域名规则也不得排在异策略的
   DOMAIN-KEYWORD 之后且域名里含该关键词（会被关键词网先吞掉）。
4. 不许有被上层 DOMAIN-SUFFIX 以不同策略覆盖的规则：某条 DOMAIN /
   DOMAIN-SUFFIX 的域名等于或属于前面某条 DOMAIN-SUFFIX 之下、且策略
   不同时，后者永远命不中且本意被篡改，拦下。同策略的覆盖只是按服务
   分组的冗余写法（如 Gemini 段细列 google.com 子域），只警告不拦截。
"""
import sys

DOMAIN_TYPES = {"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "USER-AGENT"}


def parse_rules(path):
    rules = []  # (lineno, raw, type, value, policy)
    in_rule = False
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            s = line.strip()
            if s.startswith("["):
                in_rule = s.lower() == "[rule]"
                continue
            if not in_rule or not s or s.startswith("#"):
                continue
            parts = [p.strip() for p in s.split(",")]
            if len(parts) < 2:
                continue
            rtype = parts[0].upper()
            value = parts[1] if rtype != "FINAL" else ""
            policy = parts[-1] if rtype != "FINAL" else parts[1]
            if rtype == "FINAL":
                policy = parts[1] if len(parts) > 1 else ""
            rules.append((n, s, rtype, value, policy))
    return rules


def check(path, warnings):
    errors = []
    rules = parse_rules(path)
    if not rules:
        return [f"{path}: 没解析到任何规则"]

    # 1. FINAL 必须最后
    finals = [i for i, r in enumerate(rules) if r[2] == "FINAL"]
    if not finals:
        errors.append(f"{path}: 缺 FINAL 兜底行")
    elif finals[-1] != len(rules) - 1:
        n = rules[finals[-1]][0]
        errors.append(f"{path}:{n}: FINAL 不是最后一条规则，其后还有 {len(rules) - 1 - finals[-1]} 条")

    # 2. GEOIP 不得排在域名类规则之前
    last_domain_idx = max((i for i, r in enumerate(rules) if r[2] in DOMAIN_TYPES), default=-1)
    for i, (n, raw, rtype, value, policy) in enumerate(rules):
        if rtype == "GEOIP" and i < last_domain_idx:
            dn, draw = rules[last_domain_idx][0], rules[last_domain_idx][1]
            errors.append(f"{path}:{n}: GEOIP 兜底排在域名规则之前（下方 {dn} 行 {draw} 会被它先吞掉）")

    # 5. 例外优先：DIRECT 域名规则须在 IP-CIDR 之前；域名规则不得被异策略关键词网覆盖
    first_ipcidr = min((i for i, r in enumerate(rules) if r[2].startswith("IP-CIDR")), default=None)
    keywords = []  # (keyword, policy, lineno)
    for i, (n, raw, rtype, value, policy) in enumerate(rules):
        if rtype == "DOMAIN-KEYWORD":
            keywords.append((value.lower(), policy, n))
        if rtype in ("DOMAIN", "DOMAIN-SUFFIX"):
            if policy.upper() == "DIRECT" and first_ipcidr is not None and i > first_ipcidr:
                cn = rules[first_ipcidr][0]
                errors.append(f"{path}:{n}: DIRECT 例外 {raw} 排在 IP-CIDR（第 {cn} 行起）之后，可能被按 IP 先吞掉")
            for kw, kpol, kn in keywords:
                if kpol != policy and kw and kw in value.lower():
                    errors.append(f"{path}:{n}: {raw} 会被第 {kn} 行异策略 DOMAIN-KEYWORD,{kw},{kpol} 先吞掉")

    # 3. 重复规则
    seen = {}
    for n, raw, rtype, value, policy in rules:
        key = raw.upper()
        if key in seen:
            errors.append(f"{path}:{n}: 与第 {seen[key]} 行重复: {raw}")
        seen[key] = n

    # 4. 被上层 DOMAIN-SUFFIX 覆盖
    suffixes = []  # (domain, policy, lineno)
    for n, raw, rtype, value, policy in rules:
        v = value.lower()
        if rtype in ("DOMAIN", "DOMAIN-SUFFIX"):
            for sd, spol, sn in suffixes:
                if v == sd or v.endswith("." + sd):
                    if rtype == "DOMAIN-SUFFIX" and v == sd and policy == spol:
                        continue  # 与上层完全同名同策略属重复，已由重复检查报告
                    if policy != spol:
                        errors.append(
                            f"{path}:{n}: {raw} 被第 {sn} 行的 DOMAIN-SUFFIX,{sd},{spol} 以不同策略覆盖，永远命不中"
                        )
                    else:
                        warnings.append(
                            f"{path}:{n}: {raw} 已被第 {sn} 行 DOMAIN-SUFFIX,{sd} 同策略覆盖（冗余，无害）"
                        )
                    break
            if rtype == "DOMAIN-SUFFIX":
                suffixes.append((v, policy, n))
    return errors


def main():
    all_errors = []
    warnings = []
    for path in sys.argv[1:]:
        all_errors += check(path, warnings)
    for w in warnings:
        print("LINT-WARN", w)
    if all_errors:
        for e in all_errors:
            print("LINT-FAIL", e)
        sys.exit(1)
    print("LINT-OK", ", ".join(sys.argv[1:]))


if __name__ == "__main__":
    main()
