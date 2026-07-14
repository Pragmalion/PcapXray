from collections import defaultdict


def group(findings: list[dict]) -> list[dict]:
    groups = defaultdict(list)
    for f in findings:
        groups[f["type"]].append(f)

    result = []
    for type_key, items in groups.items():
        short = items[0].copy()
        short["count"] = len(items)
        short["items"] = items
        result.append(short)

    result.sort(key=lambda g: len(g["items"]), reverse=True)
    return result
