"""Validate one UTF-8 Markdown checklist on stdin. Never mutate user files."""
import argparse
import hashlib
import html
import re
import sys
import unicodedata

FIELDS = "编号|路径|风险等级|依据与影响|当前大小|建议操作及保留对象|预计净释放|前置条件".split("|")
SIZE = re.compile(r"(?:约\s*)?\d+(?:\.\d+)?\s*(?:[KMGT]i?B|B|字节)|0")
EMPTY = re.compile(r"[-—–_.…/\\?？\s]+|同上.*|见上.*|略|待填|不详|未知|无|N/?A|None|null|TBD|TODO", re.I)


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def cells(line, number):
    line = line.strip()
    require(line.startswith("|") and line.endswith("|") and line.count("|") == 9,
            f"第 {number} 行必须有八格及首尾竖线")
    parts = [s.strip() for s in line[1:-1].split("|")]
    require(r"\|" not in line, "请勿转义列分隔符")
    return parts


ACTIONS = ("永久删除", "移入回收站", "清理", "复制", "迁移", "归档", "恢复")


def plain(value):
    # Accept emphasis around the leading verb or the complete field only.
    text = html.unescape(value).strip()
    return re.sub(r"^(\*\*|__)(.+?)\1", r"\2", text, count=1)


def validate(table):
    lines = table.strip().splitlines()
    require(len(lines) >= 3, "需要表头、分隔行和至少一个项目")
    require(cells(lines[0], 1) == FIELDS, "八列表头名称或顺序错误")
    require(all(re.fullmatch(r":?-{3,}:?", v) for v in cells(lines[1], 2)), "分隔行错误")
    ids = set()
    eligible = set()
    for number, line in enumerate(lines[2:], 3):
        row = cells(line, number)
        for field, raw in zip(FIELDS, row):
            value = html.unescape(raw).strip(" *~" + chr(96))
            require(value and not EMPTY.fullmatch(value) and
                    not any(unicodedata.category(c) in ("Cc", "Cf") for c in value)
                    and not re.search(r"<[^>]*>", value), f"第 {number} 行「{field}」为空、占位或含隐藏标记")
        key = row[0]
        require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]*", key) and key.lower() not in ids,
                f"第 {number} 行编号无效或重复")
        ids.add(key.lower())
        risk, action = plain(row[2]), plain(row[5])
        require(risk in ("低", "中", "高", "极高"), f"第 {number} 行风险等级错误")
        require(action.startswith(ACTIONS + ("保留", "跳过")), f"第 {number} 行操作动词错误")
        known = True
        for index in (4, 6):
            value = row[index]
            if re.fullmatch(r"未知（[^（）\s]+）", value):
                known = False
                continue
            if index == 6:
                value = value.removeprefix("-")
            require(SIZE.fullmatch(value), f"第 {number} 行「{FIELDS[index]}」须填数值和单位或未知（原因）")
        if known and risk != "极高" and action.startswith(ACTIONS):
            eligible.add(key.lower())
    return eligible, hashlib.sha256("\n".join(lines).encode()).hexdigest()


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, f"BLOCKED: {message}\n")


def main():
    parser = Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--request", nargs="+", metavar="ID")
    parser.add_argument("--preflight", metavar="RECEIPT")
    parser.add_argument("--approved", nargs="+", metavar="ID")
    args = parser.parse_args()
    try:
        table = sys.stdin.buffer.read().decode("utf-8-sig")
        ids, fingerprint = validate(table)
        require(not (args.request and (args.preflight is not None or args.approved)), "请求与执行复核必须分开")
        selected = [x.lower() for x in (args.request or args.approved or [])]
        require(set(selected) <= ids and len(selected) == len(set(selected)), "编号不存在、重复或不可执行")
        if args.preflight is not None or args.approved:
            receipt, _, scope = (args.preflight or "").partition(":")
            requested = scope.split(",")
            expected = hashlib.sha256((fingerprint + ":" + scope).encode()).hexdigest()
            require(args.approved and receipt == expected and set(selected) <= set(requested)
                    and set(requested) <= ids, "清单、请求范围或批准编号不符")
            print("PREFLIGHT_OK", fingerprint, *args.approved)
        elif args.request:
            scope = ",".join(selected)
            receipt = hashlib.sha256((fingerprint + ":" + scope).encode()).hexdigest()
            print("REQUEST_OK", receipt + ":" + scope)
            print("是否明确批准按上表执行以下编号的操作？", *args.request)
        else:
            print("READ_ONLY_OK", fingerprint)
    except ValueError as exc:
        print("BLOCKED:", exc, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
