"""trustmem's static check of a QNX security policy (docs/QNX-PHASE2-PLAN.md, 2.5).

Reads a QNX security policy in its text form (the language in QNX's System Security Guide, "Security policy language"),
the exact text that secpolcompile compiles, and prints a verdict: which security types a login can reach, and whether
any type but the owner's can hold, gain or unlock the ability that lets a process add or retire the owner's notes.

Usage: python3 -I qnx/policy_check.py POLICY ABILITY START_TYPE [START_TYPE...] [--pam-map FILE]... --allow FILE
       --owner-type TYPE --terminal-type TYPE --daemon-type TYPE --daemon-path PATH
Every option but --pam-map is required, and each is given once: without one of them a rule would not run, so the
check stops (exit 2) instead. The types are inputs, not names in this code: the terminal driver's type, for example,
differs between images.

A type X can become type Y when the policy lets it: X holds settypeid naming Y (a settypeid with no range names every
type, type 0 included), or a derive_type rule maps X (with any name) to Y, or a default_spawn_type rule moves X's
children to Y. All three count as edges. Rules on attributes apply to every type declared with the attribute; rules on
default_rules apply to every type (the language says only to types with an allow rule; every type is the side that
fails). An ability counts as held whether a rule grants it to root only or with nonroot. Each type named in a
pam_secpol map (user:type lines) is also a start type.

The allow-list file has one line per permitted ability: TYPE ABILITY or TYPE ABILITY:RANGE[,RANGE...] (ranges compared
as a set, spaces ignored). Every ability a reachable type holds must be listed for that type with the same ranges;
channel connect written as a class rule ("allow X T:channel connect") counts as channel_connect with that target.
gain_priv (a compile-time declaration), nonroot and noinherit are not abilities and are not checked; unlock is checked,
so the allow-list can list it. Some rules below fail a reachable type even when the allow-list lists what it holds.

Every FAIL and PARSE line starts with its rule's tag in brackets. Exit 1 (FAIL) if:
- any type but the owner's type holds ABILITY, or the owner's type is undeclared [holder];
- any type but the owner's can become a type that holds ABILITY, by any edge in any number of steps, whether a login
  reaches it or not [switch];
- any rule unlocks ABILITY (an ability a rule unlocks stays unlocked whatever other rules say) [unlock-ability];
- ABILITY is declared more than once, with default holders ("ability NAME allow { root }" gives it to every root
  process whatever its type), or not at all [declared]; default_rules grants ABILITY [default_rules];
- any type but the daemon's type may attach the daemon's path, by an allow_attach that names it or a pattern that
  matches it; any type at all, the daemon's included, may link it, by an allow_link that names it or a pattern that
  matches it (allow_link lets a process put a procmgr symbolic link, or another process's channel, at a path); or the
  daemon's type is undeclared [attach];
- a PAM map gives a user the owner's type [pam-owner];
- a start type is undeclared [start];
- an edge reachable from a start type leads to "default" (type 0, whose abilities are QNX's defaults) or to an
  undeclared type [edge];
- a type reachable from a login:
  - holds ABILITY [ability], able_priv [able_priv], or has abilities a rule unlocks [unlock];
  - holds pathspace [pathspace] or public_channel [public_channel]: it could attach a path or open a channel that a
    client takes for another server;
  - holds channel_connect, in either form, to the terminal driver's type (the owner's console is a terminal), or the
    terminal driver's type is undeclared [terminal]; holds channel_connect with no range [connect-any];
  - holds setuid, setgid, spawn_setuid or spawn_setgid with no range, a range that includes 0, or a named range (not
    evaluated) [uid0];
  - holds an ability its allow-list does not give it [allow-list];
  - has an allow_link rule, whatever its path [link]: it could put a link or another process's channel where a
    client expects a service.
Exit 2 (PARSE) on a missing or repeated option [usage], a statement [statement], class [class] or form [syntax] this
parser does not understand, a '#' inside a word [lex], a malformed ability name [ability-name], a type, attribute or
class statement whose name is not an identifier [type-name], and a type name in any other rule (allow sources and
targets, settypeid and channel_connect ranges, the type in a gain_priv class:permission:type, allow_attach and
allow_link sources and channel types, derive_type, default_spawn_type) that is not an identifier or that the policy
does not declare [name]. An option (nonroot, noinherit, unlock, or "unlocked" as the language page's prose calls it,
read as unlock) with a range stops the check [syntax]: the check does not guess how the compiler reads these forms,
and refuses them; so does an allow_attach or allow_link path that is not in plain form (a "/" at its end, "//",
or a "." or ".." part) [syntax]. Exit 0 (PASS) otherwise.

The allow_attach and allow_link paths are matched against the daemon's path as shell patterns in which '*' also
matches '/', and in which "..." (it stands for any path below that point), or one ellipsis character written for
it, matches anything, and "/..." anywhere also matches no level at all ("X/..." covers X, and
"/dev/.../x" covers "/dev/x"). A path holding "\\", "[", "]" or "?", which the check does not read as pattern characters
but fnmatch(3) would, stops the check [syntax]. These are the wider readings, so the check
fails rather than pass a pattern QNX might read as covering the path.
"""
import re
import sys

KNOWN_SKIP = {'range', 'mount_point'}                # statements that grant no ability and name no type
OPTIONS = {'nonroot', 'noinherit'}                     # rule options, not abilities
UID_ABILITIES = ('setuid', 'setgid', 'spawn_setuid', 'spawn_setgid')
SERVER_ABILITIES = ('pathspace', 'public_channel')     # each its own rule, even when allow-listed
ALL = '*all types*'                                    # the target of a settypeid with no range
WORD = re.compile(r'[{}:,]|[^\s{}:,]+')
IDENT = re.compile(r'[A-Za-z_][A-Za-z0-9_]*$')
# Each rule can be switched off, one at a time, so a test can build the broken checkers its controls run.
CHECKS = {'declared': True, 'default_rules': True, 'start': True, 'edge': True, 'ability': True, 'able_priv': True,
          'unlock': True, 'uid0': True, 'allow-list': True, 'holder': True, 'switch': True, 'unlock-ability': True,
          'name': True, 'type-name': True, 'attach': True, 'pathspace': True, 'public_channel': True,
          'terminal': True, 'connect-any': True, 'pam-owner': True, 'link': True}
ELLIPSES = ('...', '\N{HORIZONTAL ELLIPSIS}')
OPTION_WORDS = ('nonroot', 'noinherit', 'unlock', 'unlocked')  # take no range; "unlocked" (the page's prose) = unlock
REQUIRED = ('--allow', '--owner-type', '--terminal-type', '--daemon-type', '--daemon-path')


class ParseError(Exception):
    """A policy this parser will not judge. tag names the rule: lex, statement, class, syntax, ability-name,
    type-name (a name in a type, attribute or class statement) or name (a type a rule refers to)."""
    def __init__(self, tag, msg):
        super().__init__(f'[{tag}] {msg}')
        self.tag = tag


def statements(text):
    lines = []
    for n, line in enumerate(text.split('\n'), 1):
        k = line.find('#')
        if k >= 0:
            if k > 0 and not line[k - 1].isspace():
                raise ParseError('lex', f'line {n}: a "#" inside a word (QNX starts comments at "#"; whether its '
                                        f'compiler does so inside a word is not documented)')
            line = line[:k]
        lines.append(line)
    for raw in '\n'.join(lines).split(';'):
        s = ' '.join(raw.split())
        if s:
            yield s, WORD.findall(s)


def take_set(t, i):
    """A name or a { set } of names at t[i]; returns (names, next index)."""
    if i >= len(t):
        raise ParseError('syntax', 'a name or a set is missing')
    if t[i] == '{':
        j = i + 1
        names = []
        while j < len(t) and t[j] != '}':
            if t[j] in (':', ',', '{'):
                raise ParseError('syntax', f'unexpected {t[j]!r} in a set')
            names.append(t[j])
            j += 1
        if j >= len(t):
            raise ParseError('syntax', 'a set is not closed')
        return names, j + 1
    if t[i] in ('}', ':', ','):
        raise ParseError('syntax', f'unexpected {t[i]!r}')
    return [t[i]], i + 1


def covers(pattern, path):
    """True if an allow_attach or allow_link path may name path, in the wider reading (the module's last paragraph):
    "/..." anywhere is any number of levels, none included; "..." and "*" otherwise match anything, "/" included;
    every other character is itself (the parser refuses the pattern characters QNX does not document)."""
    for e in ELLIPSES[1:]:
        pattern = pattern.replace(e, ELLIPSES[0])
    rx, i = '', 0
    while i < len(pattern):
        if pattern.startswith('/...', i):
            rx, i = rx + '(?:/.*)?', i + 4
        elif pattern.startswith('...', i):
            rx, i = rx + '.*', i + 3
        elif pattern[i] == '*':
            rx, i = rx + '.*', i + 1
        else:
            rx, i = rx + re.escape(pattern[i]), i + 1
    return re.fullmatch(rx, path, re.S) is not None


def check_ability_name(name):
    if name in ('{', '}', ':', ',') or name.startswith('/') or name.endswith('/') or '//' in name:
        raise ParseError('ability-name', f'not an ability name: {name!r}')


def ability_items(t, i):
    """The ability rule's items from t[i]: one item or a { list }; an item is NAME or NAME : elem , elem ...
    gain_priv elements may themselves hold colons (class:perm:type). Returns a list of (name, [range elements])."""
    if i >= len(t):
        raise ParseError('syntax', 'no abilities')
    if t[i] != '{':
        body = t[i:]
    else:
        if t[-1] != '}':
            raise ParseError('syntax', 'the ability list is not closed, or something follows it')
        body = t[i + 1:-1]
    items = []
    k = 0
    while k < len(body):
        name = body[k]
        check_ability_name(name)
        k += 1
        elems = []
        if k < len(body) and body[k] == ':':
            k += 1
            while True:
                if k >= len(body) or body[k] in ('{', '}', ':', ','):
                    raise ParseError('syntax', f'a range for {name} is empty or malformed')
                elem = body[k]
                k += 1
                while name == 'gain_priv' and k + 1 < len(body) and body[k] == ':' and body[k + 1] not in '{}:,':
                    elem += ':' + body[k + 1]
                    k += 2
                elems.append(elem)
                if k < len(body) and body[k] == ',':
                    k += 1
                    continue
                break
        if name in OPTION_WORDS and elems:
            raise ParseError('syntax', f'the option {name} takes no range')
        items.append((name, elems))
    return items


def parse(text, ability):
    types, attrs, held, edges, declared = set(), {}, {}, {}, []
    ranges = {}  # (type, ability) -> list of range lists, one per grant ([] = no range)
    classes = {'channel'}
    refs = []            # (name, statement): every type or attribute a rule names, checked once all are declared
    unlocks = []         # statements whose ability list unlocks ABILITY
    attaches = []        # (sources, paths, statement) of every allow_attach
    links = []           # (sources, paths, statement) of every allow_link
    for raw, t in statements(text):
        kw = t[0]
        if kw == 'type':
            parts = [p for p in t[1:] if p != ',']
            if not parts:
                raise ParseError('syntax', raw)
            if CHECKS['type-name'] and any(not IDENT.match(p) for p in parts):
                raise ParseError('type-name', f'a type statement whose names are not identifiers: {raw}')
            types.add(parts[0])
            for a in parts[1:]:
                attrs.setdefault(a, set()).add(parts[0])
        elif kw == 'attribute':
            if len(t) != 2:
                raise ParseError('syntax', raw)
            if CHECKS['type-name'] and not IDENT.match(t[1]):
                raise ParseError('type-name', f'an attribute statement whose name is not an identifier: {raw}')
            attrs.setdefault(t[1], set())
        elif kw == 'ability':
            if len(t) < 2:
                raise ParseError('syntax', raw)
            check_ability_name(t[1])
            if t[1] == ability:
                declared.append(t[2:])
        elif kw == 'allow':
            srcs, i = take_set(t, 1)
            tgts, i = take_set(t, i)
            if i + 1 >= len(t) or t[i] != ':':
                raise ParseError('syntax', f'cannot read the target and class: {raw}')
            clss, j = take_set(t, i + 1)
            refs += [(n, raw) for n in srcs] + [(n, raw) for n in tgts if n != 'self']
            if 'ability' not in clss:
                unknown = [c for c in clss if c not in classes]
                if unknown:
                    raise ParseError('class', f'unknown class {unknown[0]!r}: {raw}')
                if 'channel' in clss:
                    perms = t[j:]
                    if perms and perms[0] == '{':
                        perms = [p for p in perms[1:-1]]
                    if 'connect' in perms:
                        for s in srcs:
                            held.setdefault(s, set()).add('channel_connect')
                            ranges.setdefault((s, 'channel_connect'), []).append(list(tgts))
                continue  # declared custom classes grant no ability
            for s in srcs:
                for g in tgts:
                    if g not in ('self', s):
                        raise ParseError('syntax', f'an ability rule whose object is not self: {raw}')
            items = [('unlock' if n == 'unlocked' else n, e) for n, e in ability_items(t, j)]
            names = [n for n, _ in items]
            if 'unlock' in names and ability in names:
                unlocks.append(raw)
            for name, elems in items:
                if name in ('settypeid', 'channel_connect'):
                    refs += [(e, raw) for e in elems]
                if name == 'gain_priv':
                    for e in elems:
                        parts = e.split(':')
                        if len(parts) == 3:  # class:permission:type
                            if parts[0] not in classes:
                                raise ParseError('class', f'unknown class {parts[0]!r} in gain_priv: {raw}')
                            refs.append((parts[2], raw))
                        elif len(parts) != 1:
                            raise ParseError('syntax', f'a gain_priv element that is neither an ability nor '
                                                       f'class:permission:type: {raw}')
                for s in srcs:
                    held.setdefault(s, set()).add(name)
                    ranges.setdefault((s, name), []).append(elems)
                    if name == 'settypeid':
                        for d in (elems or [ALL]):
                            edges.setdefault(s, []).append((d, 'settypeid' if elems else 'settypeid with no range'))
        elif kw in ('allow_attach', 'allow_link'):
            # The source, the paths, and a word after the path(s) that is not part of a path, which names the channel's
            # type ("allow_attach svc_t /dev/svc/* chan_t"). A path starts with "/" or "*", or carries a
            # file-type prefix ("mount:/", "all+:/dev/x"); any other word is read as a type name, so it must be one.
            srcs, i = take_set(t, 1)
            refs += [(n, raw) for n in srcs]
            rest, k, paths = t[i:], 0, []
            while k < len(rest):
                w = rest[k]
                if w in ('{', '}', ':'):
                    k += 1
                elif k + 1 < len(rest) and rest[k + 1] == ':':
                    k += 2
                elif w.startswith('/') or w.startswith('*'):
                    if w != '/' and (w.endswith('/') or '//' in w or '/./' in w or '/../' in w or w.endswith('/.')
                                     or w.endswith('/..')):
                        raise ParseError('syntax', f'not a plain path: {w!r} (whether QNX reads it as another '
                                                   f'spelling of a path is not documented): {raw}')
                    if any(c in w for c in '\\[]?'):
                        raise ParseError('syntax', f'a pattern character QNX does not document: {w!r} (QNX documents only '
                                                   f'"*" and "..." in a path): {raw}')
                    paths.append(w)
                    k += 1
                else:
                    refs.append((w, raw))
                    k += 1
            (attaches if kw == 'allow_attach' else links).append((srcs, paths, raw))
        elif kw == 'derive_type':
            srcs, i = take_set(t, 1)
            names, i = take_set(t, i)
            if i + 1 != len(t):
                raise ParseError('syntax', raw)
            refs += [(n, raw) for n in srcs] + [(t[i], raw)]
            for s in srcs:
                edges.setdefault(s, []).append((t[i], f'derive_type {"/".join(names)}'))
        elif kw == 'default_spawn_type':
            srcs, i = take_set(t, 1)
            if i + 1 != len(t):
                raise ParseError('syntax', raw)
            refs += [(n, raw) for n in srcs] + [(t[i], raw)]
            for s in srcs:
                edges.setdefault(s, []).append((t[i], 'default_spawn_type'))
        elif kw == 'class':
            if len(t) < 2:
                raise ParseError('syntax', raw)
            if CHECKS['type-name'] and not IDENT.match(t[1]):
                raise ParseError('type-name', f'a class statement whose name is not an identifier: {raw}')
            classes.add(t[1])
        elif kw in KNOWN_SKIP:
            continue
        else:
            raise ParseError('statement', f'unknown statement: {raw}')
    if CHECKS['name']:
        known = types | set(attrs)
        for name, raw in refs:
            if not IDENT.match(name):
                raise ParseError('name', f'{name!r} is not a type name (type names follow C identifiers): {raw}')
            if name not in known:
                raise ParseError('name', f'{name!r} is not declared as a type or attribute (QNX documents undeclared '
                                         f'type names as errors at compilation): {raw}')
    return types, attrs, held, edges, declared, ranges, unlocks, attaches, links


def read_allow(path):
    allow = {}  # (type, ability) -> set of frozensets of range elements
    for n, line in enumerate(open(path, encoding='utf-8'), 1):
        line = line.split('#', 1)[0].strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            raise ParseError('syntax', f'allow-list line {n}: {line}')
        typ, spec = parts[0], parts[1].replace(' ', '')
        name, _, rng = spec.partition(':')
        allow.setdefault((typ, name), set()).add(frozenset(r for r in rng.split(',') if r))
    return allow


def usage(msg):
    print(__doc__)
    print(f'PARSE: [usage] {msg}')
    return 2


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    pam_maps, opts = [], {}

    def take(flag):
        k = args.index(flag)
        value = args[k + 1] if k + 1 < len(args) else None
        del args[k:k + 2]
        return value
    while '--pam-map' in args:
        m = take('--pam-map')
        if m is None:
            return usage('--pam-map needs a file')
        pam_maps.append(m)
    for flag in REQUIRED:
        if flag in args:
            opts[flag] = take(flag)
            if flag in args:
                return usage(f'{flag} is given more than once')
    missing = [f for f in REQUIRED if not opts.get(f)]
    if len(args) < 3 or missing:
        return usage(f'POLICY, ABILITY, a start type, {", ".join(REQUIRED)} are all required'
                     f'{" (missing: " + ", ".join(missing) + ")" if missing else ""}')
    stray = [a for a in args if a.startswith('--')]
    if stray:
        return usage(f'unknown option {stray[0]}')
    allow_file, owner_type = opts['--allow'], opts['--owner-type']
    term_type, daemon_type, daemon_path = opts['--terminal-type'], opts['--daemon-type'], opts['--daemon-path']
    if not daemon_path.startswith('/'):
        return usage(f'--daemon-path must be an absolute path, not {daemon_path!r}')
    path, ability, starts = args[0], args[1], list(args[2:])
    try:
        types, attrs, held, edges, declared, ranges, unlocks, attaches, links = parse(
            open(path, encoding='utf-8').read(), ability)
        allow = read_allow(allow_file)
    except ParseError as e:
        print(f'PARSE: {e}')
        print('POLICY UNREADABLE')
        return 2
    pam_entries = []  # (map file, user, type)
    for m in pam_maps:
        for line in open(m, encoding='utf-8'):
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            user, _, typ = line.partition(':')
            if typ and typ != '-':
                starts.append(typ)
                pam_entries.append((m, user, typ))

    def names_of(t):
        return sorted({t} | {a for a, m in attrs.items() if t in m} | {'default_rules'})

    def members(name):
        """The types a rule's source names: a type, every type with an attribute, or every type for default_rules."""
        if name == 'default_rules':
            return set(types)
        return set(attrs[name]) if name in attrs else {name}

    def holds(t, name):
        return any(name in held.get(n, ()) for n in names_of(t))

    def grants(t):
        """Every (ability, range list) the type holds, through its own rules, attributes and default_rules."""
        for n in names_of(t):
            for (typ, name), lists in ranges.items():
                if typ == n:
                    for elems in lists:
                        yield name, elems

    def out_edges(t):
        for n in names_of(t):
            for dst, how in edges.get(n, ()):
                targets = sorted(types) + ['default'] if dst == ALL else sorted(attrs.get(dst, {dst}))
                for d in targets:
                    yield d, how

    def covers_uid0(elems):
        """True if the grant reaches uid 0: no range, a range starting at 0, or a named range (not evaluated)."""
        if not elems:
            return True
        for e in elems:
            lo = e.split('-', 1)[0] if not e.startswith('-') else '0'
            try:
                if int(lo, 0) == 0:
                    return True
            except ValueError:
                return True  # a named range: its values are only known at boot
        return False

    bad = 0

    def fail(tag, msg):
        nonlocal bad
        if CHECKS[tag]:
            print(f'FAIL: [{tag}] {msg}')
            bad += 1

    if not declared:
        fail('declared', f'the policy does not declare the ability {ability}')
    elif len(declared) > 1:
        fail('declared', f'{ability} is declared {len(declared)} times')
    elif not declared[0]:
        fail('declared', f'{ability} is declared without "allow {{ }}", so its default holders are not stated')
    elif declared[0] != ['allow', '{', '}']:
        fail('declared', f'{ability} is declared with default holders: {" ".join(declared[0])}')
    else:
        print(f'ok   {ability} is declared once, with no default holders')
    if ability in held.get('default_rules', ()):
        fail('default_rules', f'default_rules grants {ability} to every type')
    for raw in unlocks:
        fail('unlock-ability', f'a rule unlocks {ability} (an unlock lasts whatever other rules say): {raw}')
    if owner_type not in types:
        fail('holder', f'the owner\'s type {owner_type} is not declared, so no holder of {ability} is the owner')
    for t in sorted(types):
        if t != owner_type and holds(t, ability):
            fail('holder', f'{t} holds {ability}; only the owner\'s type {owner_type} may')
    # A type that can become a holder holds the ability in effect, since a process can take on the rights of each type
    # it may switch to or start a process in. So no type but the owner's may reach a holder, by any edge, in any
    # number of steps, whether a login reaches it or not.
    holders = {t for t in types if holds(t, ability)}
    for t in sorted(types):
        if t == owner_type:
            continue
        seen, todo, found = {t: [t]}, [t], None
        while todo and found is None:
            u = todo.pop(0)
            for d, how in out_edges(u):
                if d not in types or d in seen:
                    continue
                seen[d] = seen[u] + [f'--{how}-->', d]
                if d in holders:
                    found = d
                    break
                todo.append(d)
        if found is not None:
            fail('switch', f'{t} can become {found}, which holds {ability}: {" ".join(seen[found])}')
    # Only the daemon may attach its path: another type that attached it first would receive the owner's adds.
    if daemon_type not in types:
        fail('attach', f'the daemon\'s type {daemon_type} is not declared, so no rule can be checked against it')
    for srcs, pats, raw in attaches:
        hit = [p for p in pats if covers(p, daemon_path)]
        if not hit:
            continue
        for s in srcs:
            for t in sorted(members(s)):
                if t != daemon_type:
                    fail('attach', f'{t} may attach {hit[0]}, which covers the daemon\'s path {daemon_path}; only the '
                                   f'daemon\'s type {daemon_type} may: {raw}')
    for srcs, pats, raw in links:
        hit = [p for p in pats if covers(p, daemon_path)]
        if not hit:
            continue
        for s in srcs:
            for t in sorted(members(s)):
                fail('attach', f'{t} may link {hit[0]}, which covers the daemon\'s path {daemon_path}; no type may link '
                               f'it (a link there, or another process\'s channel, would receive the owner\'s adds): {raw}')
    for m, user, typ in pam_entries:
        if typ == owner_type:
            fail('pam-owner', f'the PAM map {m} gives user {user} the owner\'s type {owner_type}, so a login starts '
                              f'in it')
    if term_type not in types:
        fail('terminal', f'the terminal driver\'s type {term_type} is not declared, so no rule can be checked against '
                         f'it')
    for start in dict.fromkeys(starts):
        if start not in types:
            fail('start', f'start type {start} is not declared')
            continue
        seen = {start: [start]}
        todo = [start]
        while todo:
            t = todo.pop()
            for d, how in out_edges(t):
                if d == 'default' or d not in types:
                    where = 'type 0 (default)' if d == 'default' else f'undeclared {d!r}'
                    fail('edge', f'{t} can switch to {where} by {how}, reachable from {start}')
                    continue
                if d not in seen:
                    seen[d] = seen[t] + [f'--{how}-->', d]
                    todo.append(d)
        reach = sorted(seen)
        print(f'from {start}: {len(reach)} types reachable: {" ".join(reach)}')
        for t in reach:
            path_ = " ".join(seen[t])
            if holds(t, ability):
                fail('ability', f'{t} holds {ability}, reachable from {start}: {path_}')
            if holds(t, 'able_priv'):
                fail('able_priv', f'{t} holds able_priv (it can enable a denied ability or widen one), reachable from '
                                  f'{start}: {path_}')
            for srcs, pats, raw in links:
                if set(srcs) & set(names_of(t)):
                    fail('link', f'{t} may create a link or attach another process\'s channel at {", ".join(pats)}, '
                                 f'reachable from {start}: {path_}')
            if holds(t, 'unlock'):
                fail('unlock', f'{t} has abilities a rule unlocks (it can change them from what the policy grants), '
                               f'reachable from {start}: {path_}')
            for name in SERVER_ABILITIES:
                if holds(t, name):
                    fail(name, f'{t} holds {name} (it could serve a path or channel a client takes for another '
                               f'server), reachable from {start}: {path_}')
            for name, elems in grants(t):
                if name in UID_ABILITIES and covers_uid0(elems):
                    r = f'{name}:{",".join(elems)}' if elems else f'{name} with no range'
                    fail('uid0', f'{t} holds {r} (a route to uid 0), reachable from {start}: {path_}')
                if name == 'channel_connect':
                    if not elems:
                        fail('connect-any', f'{t} holds channel_connect with no range (it may connect to every '
                                            f'channel), reachable from {start}: {path_}')
                    elif term_type in {m for e in elems for m in (members(t if e == 'self' else e))}:
                        fail('terminal', f'{t} holds channel_connect:{",".join(elems)}, which reaches the terminal '
                                         f'driver\'s type {term_type}, reachable from {start}: {path_}')
                if name not in OPTIONS and name != 'gain_priv':
                    if frozenset(elems) not in allow.get((t, name), set()):
                        r = f'{name}:{",".join(elems)}' if elems else name
                        fail('allow-list', f'{t} holds {r}, which its allow-list does not give it, reachable from '
                                           f'{start}: {path_}')
    print('POLICY FAIL' if bad else 'POLICY PASS')
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main())
