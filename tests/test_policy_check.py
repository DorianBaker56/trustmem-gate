"""The static check of the QNX security policy, qnx/policy_check.py (docs/QNX-PHASE2-PLAN.md, 2.5 and step S4).

The clean base is tests/policy/base.secpol (a test stand-in for the rest of an image's policy) followed by
qnx/policy/trustmem.secpol (trustmem's own fragment), checked with tests/policy/allow.txt. Each case edits that base
and must give its exit code: 0 (PASS, with no FAIL or PARSE line), 1 (FAIL) or 2 (PARSE, the check stops). A FAIL or
PARSE case is right only if a line of that kind starts with the case's rule tag and holds the case's text, so a case
cannot be satisfied by another rule's failure.

Then the controls: the cases run against broken checkers, built here by switching one rule of the checker's CHECKS
table off, or by forcing its exit code.
- For each rule in CHECKS, exactly the cases tagged with that rule must go wrong, and at least one of them must pass
  outright (exit 0 where 1 or 2 is required), so the rule is shown to be needed, not only its message. default_rules
  is the exception: its grant reaches every type, so the holder rule fails it too.
- A checker that always exits 0 must make exactly the cases that must exit 1 or 2 go wrong.
- A checker that fails every run (it adds a FAIL line and exits 1) must make exactly the cases that must exit 0 or 2
  go wrong.
The parse rules without a switch (lex, statement, class, syntax, ability-name, usage) are covered by those two.

Cases run in this process, by calling policy_check.main(); a few also run through the command line, which must give
the same exit code and lines. Exits non-zero on any wrong case or failed control, or if no case ran.
Usage: python3 -I tests/test_policy_check.py
"""
import contextlib
import io
import os
import re
import subprocess
import sys
import tempfile
import traceback

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CHECKER = os.path.join(ROOT, 'qnx', 'policy_check.py')
sys.path.insert(0, os.path.join(ROOT, 'qnx'))  # -I leaves the script's folder off the path
import policy_check  # noqa: E402

ABILITY = 'trustmem/owner_add'
OWNER = 'trustmem_owner_t'
TERM = 'term_driver_t'
DAEMON = 'trustmem_t'
DAEMON_PATH = '/dev/trustmem'
NEEDS_NO_SOLE_CASE = {'default_rules'}
RESULT = re.compile(r'^(FAIL|PARSE): ')


def read(*parts):
    with open(os.path.join(ROOT, *parts), encoding='utf-8') as f:
        return f.read()


BASE = read('tests', 'policy', 'base.secpol') + '\n' + read('qnx', 'policy', 'trustmem.secpol')
ALLOW = read('tests', 'policy', 'allow.txt')
PAM_CLEAN = read('tests', 'policy', 'pam-map.txt')
PAM_OWNER = 'agent:user_agent_t\nowner:trustmem_owner_t\n*:-\n'


def edit(text, old, new):
    """Replace old with new in text; old must occur exactly once, so a changed base cannot make an edit vanish."""
    n = text.count(old)
    if n != 1:
        raise SystemExit(f'POLICY CHECK TEST FAIL: the base holds {old!r} {n} times, not once')
    return text.replace(old, new)


def plus(rule):
    return BASE + '\n' + rule + '\n'


class Case:
    def __init__(self, name, want, tag, text, policy, allow_add='', pam=None, owner=OWNER, term=TERM,
                 daemon=DAEMON, daemon_path=DAEMON_PATH, starts=('sshd_t',), argv=None):
        self.name, self.want, self.tag, self.text = name, want, tag, text
        self.policy, self.allow_add, self.pam, self.argv = policy, allow_add, pam, argv
        self.owner, self.term, self.daemon, self.daemon_path, self.starts = owner, term, daemon, daemon_path, starts

    def materialize(self, folder):
        """Writes the case's files and sets self.args, the checker's command line."""
        pol = os.path.join(folder, f'{self.name}.secpol')
        with open(pol, 'w', encoding='utf-8') as f:
            f.write(self.policy)
        allow = os.path.join(folder, f'{self.name}.allow')
        with open(allow, 'w', encoding='utf-8') as f:
            f.write(ALLOW + ('\n' + self.allow_add + '\n' if self.allow_add else ''))
        pam = []
        if self.pam is not None:
            pam_file = os.path.join(folder, f'{self.name}.pam')
            with open(pam_file, 'w', encoding='utf-8') as f:
                f.write(self.pam)
            pam = ['--pam-map', pam_file]
        if self.argv is not None:  # a usage case: the command line is the case
            self.args = [a.format(policy=pol, allow=allow) for a in self.argv]
            return
        self.args = [pol, ABILITY, *self.starts, *pam, '--allow', allow, '--owner-type', self.owner,
                     '--terminal-type', self.term, '--daemon-type', self.daemon, '--daemon-path', self.daemon_path]


def cases():
    c = []

    def add(*a, **k):
        c.append(Case(*a, **k))

    root_login = edit(BASE, 'settypeid:sshd_privsep_t,user_agent_t', 'settypeid:sshd_privsep_t,user_agent_t,user_root_t')
    harness = plus(f'allow user_root_t self:ability {{ settypeid:{OWNER} }};')
    decl = f'ability {ABILITY} allow {{ }};'
    # The kinds of the research round's case list, re-expressed on this base (same names where they carry over).
    add('enforced', 1, 'ability', f'{OWNER} holds {ABILITY}, reachable from sshd_t',
        root_login + f'\nallow user_root_t self:ability {{ settypeid:{OWNER} }};\n')
    add('pass-no-root-login', 0, '-', '', BASE)
    add('clean-with-pam-map', 0, '-', '', BASE, pam=PAM_CLEAN)
    add('root-login-kept', 1, 'uid0', 'user_root_t holds setuid:0 (a route to uid 0)', root_login)
    add('declared-root-default', 1, 'declared', 'declared with default holders: allow { root }',
        edit(BASE, decl, f'ability {ABILITY} allow {{ root }};'))
    add('not-declared', 1, 'declared', 'does not declare the ability', edit(BASE, decl, ''))
    add('spaced-colon', 1, 'ability', f'user_agent_t holds {ABILITY}',
        plus(f'allow user_agent_t self : ability {{ {ABILITY} }};'))
    add('spaced-colon-2', 1, 'ability', f'user_agent_t holds {ABILITY}',
        plus(f'allow user_agent_t self :ability {{ {ABILITY} }};'))
    add('comma-space', 1, 'uid0',
        'user_root_t holds setuid:0 (a route to uid 0), reachable from sshd_t: sshd_t --settypeid--> user_root_t',
        edit(BASE, 'settypeid:sshd_privsep_t,user_agent_t', 'settypeid:sshd_privsep_t, user_agent_t, user_root_t'))
    add('default-rules', 1, 'default_rules', f'default_rules grants {ABILITY}',
        plus(f'allow default_rules self:ability {{ {ABILITY} }};'))
    add('braced-self', 1, 'ability', f'user_agent_t holds {ABILITY}',
        plus(f'allow user_agent_t {{ self }}:ability {{ {ABILITY} }};'))
    add('duplicate-declaration', 1, 'declared', 'is declared 2 times',
        f'ability {ABILITY} allow {{ nonroot root }};\n' + BASE)
    add('edge-to-default', 1, 'edge', 'can switch to type 0 (default) by settypeid',
        plus('allow user_agent_t self:ability { settypeid:default };'))
    add('settypeid-no-range', 1, 'edge', 'by settypeid with no range',
        plus('allow user_agent_t self:ability { settypeid };'))
    add('settypeid-no-range-bare', 1, 'edge', 'by settypeid with no range', plus('allow sshd_t self:ability settypeid;'))
    add('default-rules-settypeid', 1, 'edge', 'by settypeid with no range',
        plus('allow default_rules self:ability settypeid;'))
    add('settypeid-no-range-nonroot', 1, 'edge', 'by settypeid with no range',
        plus('allow user_agent_t self:ability { nonroot settypeid };'))
    add('settypeid-in-block', 1, 'edge', 'by settypeid with no range',
        edit(BASE, 'allow user_agent_t self:ability {\n', 'allow user_agent_t self:ability {\n    settypeid\n'))
    add('class-set', 1, 'ability', f'user_agent_t holds {ABILITY}',
        plus(f'allow user_agent_t self:{{ ability }} {{ {ABILITY} }};'))
    add('unknown-class', 2, 'class', "unknown class 'frobnicate'",
        plus(f'allow user_agent_t self:frobnicate {{ {ABILITY} }};'))
    add('uid0-setuid', 1, 'uid0', 'holds setuid:0 (a route to uid 0)',
        plus('allow user_agent_t self:ability { nonroot setuid:0 };'))
    add('uid0-no-range', 1, 'uid0', 'holds spawn_setuid with no range (a route to uid 0)',
        plus('allow user_agent_t self:ability { spawn_setuid };'))
    add('uid0-range', 1, 'uid0', 'holds setgid:0-100 (a route to uid 0)',
        plus('allow user_agent_t self:ability { setgid:0-100 };'))
    add('uid0-named-range', 1, 'uid0', 'holds setuid:users (a route to uid 0)',
        plus('allow user_agent_t self:ability { setuid:users };'))
    add('uid-not-0', 1, 'allow-list', 'holds setuid:1008,2000-2005, which its allow-list does not give it',
        plus('allow user_agent_t self:ability { setuid:1008,2000-2005 };'))
    add('able-priv', 1, 'able_priv', 'user_agent_t holds able_priv',
        plus('allow user_agent_t self:ability { able_priv };'))
    for a in ('xprocess_debug', 'xprocess_debug:0', 'xprocess_debug:1007', 'xprocess_able', 'xprocess_mem_read',
              'mem_phys', 'io:1'):
        add(f'unlisted-{a.replace(":", "-")}', 1, 'allow-list', f'user_agent_t holds {a}, which its allow-list does not',
            plus(f'allow user_agent_t self:ability {{ nonroot {a} }};'))
    add('default-rules-unlisted', 1, 'allow-list', 'holds xprocess_debug, which its allow-list does not give it',
        plus('allow default_rules self:ability { xprocess_debug };'))
    add('channel-class-form', 1, 'allow-list', 'holds channel_connect:disk_t, which its allow-list does not give it',
        plus('allow user_agent_t disk_t:channel connect;'))
    add('unlock', 1, 'unlock', 'user_agent_t has abilities a rule unlocks',
        plus('allow user_agent_t self:ability { unlock spawn };'))
    add('hash-in-word', 2, 'lex', 'a "#" inside a word',
        plus(f'mount_point 0:0 rw------- /dev/tm#1;\nallow user_agent_t self:ability {{ {ABILITY} }};'))
    add('hash-in-type', 2, 'lex', 'a "#" inside a word',
        plus(f'type spare_t#x;\nallow user_agent_t self:ability {{ {ABILITY} }};'))
    add('spaced-slash', 2, 'ability-name', 'not an ability name',
        plus('allow user_agent_t self:ability { trustmem / owner_add };'))
    add('gain-priv-class-triple', 0, '-', '',
        plus('class file { read write }; allow sshd_t self:ability { gain_priv: file:read:sshd_t };'))
    add('comment-after-space', 0, '-', '',
        plus('allow user_agent_t self:ability { nonroot spawn }; # a comment after a space is fine'))
    add('usual-form', 1, 'ability', f'user_agent_t holds {ABILITY}',
        plus(f'allow user_agent_t self:ability {{ {ABILITY} }};'))
    add('attribute-grant', 1, 'ability', f'x_agent_t holds {ABILITY}',
        plus(f'attribute agents; type x_agent_t, agents; allow agents self:ability {{ {ABILITY} }}; '
             f'allow sshd_t self:ability {{ settypeid:x_agent_t }};'))
    add('declared-class', 0, '-', '', plus('class file { read write }; allow user_agent_t logger_t:file read;'))
    add('unknown-statement', 2, 'statement', 'unknown statement', plus(f'frobnicate user_agent_t {ABILITY};'))
    add('pam-map-names-owner-type', 1, 'ability', f'{OWNER} holds {ABILITY}', BASE, pam=PAM_OWNER)
    # Cases only one rule can catch: the allow-list copy lists what the case grants.
    owner_abilities = f'{OWNER} {ABILITY}\n{OWNER} channel_connect:{DAEMON}'
    owner_reachable = plus(f'allow user_agent_t self:ability {{ settypeid:{OWNER} gain_priv:{ABILITY} }};')
    add('owner-reachable', 1, 'ability',
        f'{OWNER} holds {ABILITY}, reachable from sshd_t: sshd_t --settypeid--> user_agent_t --settypeid--> {OWNER}',
        owner_reachable, allow_add=f'user_agent_t settypeid:{OWNER}\n' + owner_abilities)
    add('switch-login-type', 1, 'switch',
        f'user_agent_t can become {OWNER}, which holds {ABILITY}: user_agent_t --settypeid--> {OWNER}',
        owner_reachable, allow_add=f'user_agent_t settypeid:{OWNER}\n' + owner_abilities)
    add('pam-map-owner-allow-listed', 1, 'ability', f'{OWNER} holds {ABILITY}, reachable from {OWNER}: {OWNER}',
        BASE, allow_add=owner_abilities, pam=PAM_OWNER)
    add('owner-as-login-type', 1, 'ability', f'{OWNER} holds {ABILITY}, reachable from {OWNER}: {OWNER}',
        BASE, allow_add=owner_abilities, starts=('sshd_t', OWNER))
    able_priv = plus('allow user_agent_t self:ability { able_priv };')
    add('able-priv-allow-listed', 1, 'able_priv', 'user_agent_t holds able_priv', able_priv,
        allow_add='user_agent_t able_priv')
    add('unlock-allow-listed', 1, 'unlock', 'user_agent_t has abilities a rule unlocks',
        plus('allow user_agent_t self:ability { unlock spawn };'), allow_add='user_agent_t unlock')
    add('uid0-allow-listed', 1, 'uid0', 'user_agent_t holds setuid:0 (a route to uid 0)',
        plus('allow user_agent_t self:ability { nonroot setuid:0 };'), allow_add='user_agent_t setuid:0')
    add('edge-allow-listed', 1, 'edge', 'user_agent_t can switch to type 0 (default) by settypeid',
        plus('allow user_agent_t self:ability { settypeid:default };'), allow_add='user_agent_t settypeid:default')
    # Holders and unlocks of the ability on types no login reaches.
    add('holder-unreachable', 1, 'holder', f"netstack_t holds {ABILITY}; only the owner's type {OWNER} may",
        plus(f'allow netstack_t self:ability {{ nonroot {ABILITY} }};'))
    add('holder-attribute', 1, 'holder', f"extra_t holds {ABILITY}; only the owner's type {OWNER} may",
        plus(f'attribute ab_holders; type extra_t, ab_holders; allow ab_holders self:ability {{ {ABILITY} }};'))
    add('owner-type-typo', 1, 'holder', "the owner's type trustmem_ownr_t is not declared", BASE,
        owner='trustmem_ownr_t')
    add('unlock-ability-owner', 1, 'unlock-ability', f'a rule unlocks {ABILITY}',
        plus(f'allow {OWNER} self:ability {{ nonroot unlock {ABILITY} }};'))
    # Type names in every rule that names types.
    add('name-not-ident', 2, 'name', "'user_agent_t.' is not a type name",
        plus(f'allow user_agent_t. self:ability {{ nonroot {ABILITY} }};'))
    add('name-undeclared-source', 2, 'name', "'user_agnet_t' is not declared",
        plus(f'allow user_agnet_t self:ability {{ nonroot {ABILITY} }};'))
    add('name-class-target', 2, 'name', "'term_drivr_t' is not declared",
        plus('allow user_agent_t term_drivr_t:channel connect;'))
    add('name-settypeid-range', 2, 'name', "'user_root_tt' is not declared",
        plus('allow user_agent_t self:ability { settypeid:user_root_tt };'))
    add('name-channel-range', 2, 'name', "'term_driver_t.' is not a type name",
        plus('allow user_agent_t self:ability { channel_connect:term_driver_t. };'))
    add('name-derive-dest', 2, 'name', "'user_rot_t' is not declared", plus('derive_type user_agent_t run user_rot_t;'))
    add('name-derive-source', 2, 'name', "'user_agent_t.' is not a type name",
        plus(f'derive_type user_agent_t. run {OWNER};'))
    add('name-default-spawn', 2, 'name', "'user_agent_t.' is not a type name",
        plus(f'default_spawn_type user_agent_t. {OWNER};'))
    add('name-allow-attach', 2, 'name', "'user_agent_t.' is not a type name",
        plus(f'allow_attach user_agent_t. {DAEMON_PATH};'))
    add('name-allow-link', 2, 'name', "'user_agnet_t' is not declared", plus(f'allow_link user_agnet_t {DAEMON_PATH};'))
    add('type-name-bad', 2, 'type-name', 'a type statement whose names are not identifiers', plus('type 9spare_t;'))
    add('start-undeclared', 1, 'start', 'start type user_agnet_t is not declared', BASE, pam='agent:user_agnet_t\n*:-\n')
    # Types no login reaches that can switch into the owner's type, by each kind of edge.
    add('switch-harness', 1, 'switch',
        f'user_root_t can become {OWNER}, which holds {ABILITY}: user_root_t --settypeid--> {OWNER}', harness)
    add('switch-settypeid', 1, 'switch',
        f'netstack_t can become {OWNER}, which holds {ABILITY}: netstack_t --settypeid--> {OWNER}',
        plus(f'allow netstack_t self:ability {{ nonroot settypeid:{OWNER} gain_priv:{ABILITY} }};'))
    add('switch-default-spawn', 1, 'switch',
        f'netstack_t can become {OWNER}, which holds {ABILITY}: netstack_t --default_spawn_type--> {OWNER}',
        plus(f'default_spawn_type netstack_t {OWNER};'))
    add('switch-derive', 1, 'switch',
        f'netstack_t can become {OWNER}, which holds {ABILITY}: netstack_t --derive_type run--> {OWNER}',
        plus(f'derive_type netstack_t run {OWNER};'))
    add('switch-no-range', 1, 'switch',
        f'netstack_t can become {OWNER}, which holds {ABILITY}: netstack_t --settypeid with no range--> {OWNER}',
        plus('allow netstack_t self:ability { nonroot settypeid };'))
    add('name-attach-channel-type', 2, 'name', "'logger_tt' is not declared",
        plus('allow_attach logger_t /dev/slog-x logger_tt;'))
    add('name-gain-priv-type', 2, 'name', "'sshd_tt' is not declared",
        plus('class file { read write }; allow sshd_t self:ability { gain_priv: file:read:sshd_tt };'))
    add('gain-priv-unknown-class', 2, 'class', "unknown class 'nofile' in gain_priv",
        plus('allow sshd_t self:ability { gain_priv: nofile:read:sshd_t };'))
    add('unlocked-spelling', 1, 'unlock-ability', f'a rule unlocks {ABILITY}',
        plus(f'allow {OWNER} self:ability {{ nonroot unlocked {ABILITY} }};'))
    add('unlock-range', 2, 'syntax', 'the option unlock takes no range',
        plus(f'allow {OWNER} self:ability {{ nonroot unlock:{ABILITY} }};'))
    add('unclosed-ability-list', 2, 'syntax', 'the ability list is not closed',
        plus('allow user_agent_t self:ability { spawn;'))

    # The rules plan 2.5 adds. pathspace and public_channel on a reachable type, listed or not.
    for a in ('pathspace', 'public_channel'):
        add(f'{a}-reachable', 1, a, f'user_agent_t holds {a}', plus(f'allow user_agent_t self:ability {{ nonroot {a} }};'))
        add(f'{a}-allow-listed', 1, a, f'user_agent_t holds {a}', plus(f'allow user_agent_t self:ability {{ {a} }};'),
            allow_add=f'user_agent_t {a}')
        add(f'{a}-default-rules', 1, a, f'sshd_t holds {a}', plus(f'allow default_rules self:ability {{ {a} }};'))
    # Channel connect to the terminal driver's type, in both forms, and with no range.
    reaches = f"which reaches the terminal driver's type {TERM}"
    add('terminal-ability-form', 1, 'terminal', f'user_agent_t holds channel_connect:{TERM}, {reaches}',
        plus(f'allow user_agent_t self:ability {{ nonroot channel_connect:{TERM} }};'),
        allow_add=f'user_agent_t channel_connect:{TERM}')
    add('terminal-class-form', 1, 'terminal', f'user_agent_t holds channel_connect:{TERM}, {reaches}',
        plus(f'allow user_agent_t {TERM}:channel connect;'), allow_add=f'user_agent_t channel_connect:{TERM}')
    add('terminal-class-braced', 1, 'terminal', f'user_agent_t holds channel_connect:{TERM}, {reaches}',
        plus(f'allow user_agent_t {TERM}:channel {{ connect }};'))
    add('terminal-in-range', 1, 'terminal', f'sshd_privsep_t holds channel_connect:logger_t,{TERM}, {reaches}',
        plus(f'allow sshd_privsep_t self:ability {{ nonroot channel_connect:logger_t,{TERM} }};'))
    add('terminal-attribute', 1, 'terminal', f'user_agent_t holds channel_connect:ttys, {reaches}',
        edit(BASE, f'type {TERM};', f'attribute ttys;\ntype {TERM}, ttys;') +
        '\nallow user_agent_t ttys:channel connect;\n')
    add('terminal-type-undeclared', 1, 'terminal', "the terminal driver's type term_drivr_t is not declared", BASE,
        term='term_drivr_t')
    add('terminal-other-channel', 0, '-', '', plus('allow user_agent_t pipe_t:channel connect;'),
        allow_add='user_agent_t channel_connect:pipe_t')
    add('connect-no-range', 1, 'connect-any', 'user_agent_t holds channel_connect with no range',
        plus('allow user_agent_t self:ability { nonroot channel_connect };'),
        allow_add='user_agent_t channel_connect')
    add('connect-no-range-unlisted', 1, 'connect-any', 'sshd_t holds channel_connect with no range',
        plus('allow sshd_t self:ability channel_connect;'))
    # A second type that may attach the daemon's path.
    covers = f"which covers the daemon's path {DAEMON_PATH}; only the daemon's type {DAEMON} may"
    add('attach-second-type', 1, 'attach', f'netstack_t may attach {DAEMON_PATH}, {covers}',
        plus(f'allow_attach netstack_t {DAEMON_PATH};'))
    add('attach-login-type', 1, 'attach', f'user_agent_t may attach {DAEMON_PATH}, {covers}',
        plus(f'allow_attach user_agent_t {DAEMON_PATH};'))
    add('attach-in-set', 1, 'attach', f'netstack_t may attach {DAEMON_PATH}, {covers}',
        plus(f'allow_attach netstack_t {{\n    /dev/socket2\n    {DAEMON_PATH}\n}};'))
    add('attach-wildcard', 1, 'attach', f'netstack_t may attach /dev/*, {covers}',
        plus('allow_attach netstack_t /dev/*;'))
    add('attach-prefix-form', 1, 'attach', f'netstack_t may attach {DAEMON_PATH}, {covers}',
        plus(f'allow_attach netstack_t all+:{DAEMON_PATH};'))
    add('attach-attribute', 1, 'attach', f'extra_t may attach {DAEMON_PATH}, {covers}',
        plus(f'attribute attachers; type extra_t, attachers; allow_attach attachers {DAEMON_PATH};'))
    add('attach-daemon-type-undeclared', 1, 'attach', "the daemon's type trustmem_tt is not declared", BASE,
        daemon='trustmem_tt')
    add('attach-other-path', 0, '-', '', plus(f'allow_attach netstack_t {DAEMON_PATH}2;'))
    # QNX's "..." in an allow_attach or allow_link path stands for any path below that point. The check also reads
    # "X/..." as covering X itself, and one ellipsis character as "...".
    add('attach-ellipsis', 1, 'attach', f'netstack_t may attach /dev/..., {covers}', plus('allow_attach netstack_t /dev/...;'))
    add('attach-ellipsis-root', 1, 'attach', f'netstack_t may attach /..., {covers}', plus('allow_attach netstack_t /...;'))
    add('attach-ellipsis-below', 1, 'attach', f'netstack_t may attach {DAEMON_PATH}/..., {covers}',
        plus(f'allow_attach netstack_t {DAEMON_PATH}/...;'))
    add('attach-ellipsis-char', 1, 'attach', f'netstack_t may attach /dev/{chr(0x2026)}, {covers}',
        plus(f'allow_attach netstack_t /dev/{chr(0x2026)};'))
    add('attach-ellipsis-other-folder', 0, '-', '', plus('allow_attach netstack_t /usr/...;'))
    # Spellings QNX may read as the daemon's path but that are not it as text: the check stops rather than guess.
    for name, p in (('trailing-slash', f'{DAEMON_PATH}/'), ('double-slash', '/dev//trustmem'),
                    ('dot', '/dev/./trustmem'), ('dot-dot', '/dev/x/../trustmem'), ('leading-double-slash', '//dev/trustmem')):
        add(f'attach-path-{name}', 2, 'syntax', f'not a plain path: {p!r}', plus(f'allow_attach netstack_t {p};'))
    # An ellipsis inside a path covers no levels too, whichever spelling comes first (the review of S4, finding 1).
    add('attach-ellipsis-middle', 1, 'attach', f'netstack_t may attach /dev/.../trustmem, {covers}',
        plus('allow_attach netstack_t /dev/.../trustmem;'))
    add('attach-ellipsis-mixed', 1, 'attach', f'netstack_t may attach {DAEMON_PATH}/.../{chr(0x2026)}, {covers}',
        plus(f'allow_attach netstack_t {DAEMON_PATH}/.../{chr(0x2026)};'))
    # Pattern characters QNX does not document (only * and ... are): fnmatch(3) would read them (finding 2).
    for name, p in (('backslash', '/dev/\\trustmem'), ('bracket', '/dev/[^x]rustmem'), ('question', '/dev/trustme?')):
        add(f'attach-path-{name}', 2, 'syntax', f'a pattern character QNX does not document: {p!r}',
            plus(f'allow_attach netstack_t {p};'))
    add('link-path-backslash', 2, 'syntax', "a pattern character QNX does not document: '/dev/\\\\trustmem'",
        plus('allow_link netstack_t /dev/\\trustmem;'))
    add('link-path-dot-dot', 2, 'syntax', "not a plain path: '/dev/x/../trustmem'",
        plus('allow_link netstack_t /dev/x/../trustmem;'))
    # allow_link (PM7): it lets a process create a procmgr symbolic link, or attach another process's channel, at a
    # path. No type a login reaches may hold one, whatever the path, and no type at all may link the daemon's path.
    may_link = 'may create a link or attach another process\'s channel at'
    add('link-login-type', 1, 'link', f'user_agent_t {may_link} /usr/lib/ldqnx-64.so.2',
        plus('allow_link user_agent_t /usr/lib/ldqnx-64.so.2;'))
    add('link-login-attribute', 1, 'link', f'sshd_privsep_t {may_link} /tmp/x',
        edit(BASE, 'type sshd_privsep_t;', 'attribute linkers;\ntype sshd_privsep_t, linkers;') +
        '\nallow_link linkers { /tmp/x };\n')
    add('link-default-rules', 1, 'link', f'sshd_t {may_link} /tmp/x', plus('allow_link default_rules /tmp/x;'))
    add('link-unreachable', 0, '-', '', plus('allow_link netstack_t /usr/lib/ldqnx-64.so.2;'))
    no_link = f"which covers the daemon's path {DAEMON_PATH}; no type may link it"
    add('link-daemon-path', 1, 'attach', f'netstack_t may link {DAEMON_PATH}, {no_link}',
        plus(f'allow_link netstack_t {DAEMON_PATH};'))
    add('link-daemon-path-ellipsis', 1, 'attach', f'disk_t may link /dev/..., {no_link}', plus('allow_link disk_t /dev/...;'))
    add('link-daemon-own-type', 1, 'attach', f'{DAEMON} may link {DAEMON_PATH}, {no_link}',
        plus(f'allow_link {DAEMON} {DAEMON_PATH};'))
    # The plan's P5: the owner mapped to the owner's type in the PAM map, with a settypeid grant to it in sshd's type.
    gives = f"gives user owner the owner's type {OWNER}, so a login starts in it"
    add('pam-owner-p5', 1, 'pam-owner', gives,
        edit(BASE, 'settypeid:sshd_privsep_t,user_agent_t', f'settypeid:sshd_privsep_t,user_agent_t,{OWNER}'),
        pam=PAM_OWNER, allow_add=f'sshd_t settypeid:sshd_privsep_t,user_agent_t,{OWNER}')
    # The same map on a policy whose owner's type holds nothing yet: only this rule can catch it.
    add('pam-owner-no-grant', 1, 'pam-owner', gives, edit(BASE, f'    {ABILITY}\n', ''), pam=PAM_OWNER,
        allow_add=f'{OWNER} channel_connect:{DAEMON}')
    # The command line: every option but --pam-map is required, once; the check stops without one.
    full = ['{policy}', ABILITY, 'sshd_t', '--allow', '{allow}', '--owner-type', OWNER, '--terminal-type', TERM,
            '--daemon-type', DAEMON, '--daemon-path', DAEMON_PATH]
    for flag in ('--allow', '--owner-type', '--terminal-type', '--daemon-type', '--daemon-path'):
        k = full.index(flag)
        add(f'usage-no{flag[1:]}', 2, 'usage', f'(missing: {flag})', BASE, argv=full[:k] + full[k + 2:])
    add('usage-repeated-option', 2, 'usage', '--owner-type is given more than once', BASE,
        argv=full + ['--owner-type', 'user_agent_t'])
    add('usage-pam-map-no-file', 2, 'usage', '--pam-map needs a file', BASE, argv=full + ['--pam-map'])
    add('usage-relative-daemon-path', 2, 'usage', '--daemon-path must be an absolute path', BASE,
        argv=full[:-1] + ['dev/trustmem'])
    add('usage-unknown-option', 2, 'usage', 'unknown option --owner', BASE, argv=full + ['--owner', OWNER])
    add('usage-no-start-type', 2, 'usage', 'a start type', BASE, argv=full[:2] + full[3:])
    return c


def call(args, broken):
    """Runs the checker in this process, as broken says: '' (the real one), a rule switched off, always-exit-0 or
    always-exit-1. Returns (exit code, output)."""
    saved = dict(policy_check.CHECKS)
    out = io.StringIO()
    try:
        if broken in policy_check.CHECKS:
            policy_check.CHECKS[broken] = False
        with contextlib.redirect_stdout(out):
            code = policy_check.main(list(args))
            if broken == 'always-exit-0':
                code = 0
            elif broken == 'always-exit-1':
                print('FAIL: [always] forced')
                code = 1
    except Exception:  # a crash is never a right answer
        return 99, out.getvalue() + traceback.format_exc()
    finally:
        policy_check.CHECKS.clear()
        policy_check.CHECKS.update(saved)
    return code, out.getvalue()


def judge(case, code, output):
    """(ok, the line shown): the runner's rule, a FAIL or PARSE line of the right kind, tag and text."""
    lines = [ln for ln in output.splitlines() if RESULT.match(ln)]
    if case.want == 0:
        return code == 0 and not lines, (lines[0] if lines else 'no FAIL or PARSE line')
    kind = 'FAIL' if case.want == 1 else 'PARSE'
    hit = [ln for ln in lines if ln.startswith(f'{kind}: [{case.tag}] ') and case.text in ln]
    return code == case.want and bool(hit), (hit or lines or ['no FAIL or PARSE line'])[0]


def run_all(all_cases, broken):
    res = {}
    for case in all_cases:
        code, output = call(case.args, broken)
        ok, shown = judge(case, code, output)
        res[case.name] = dict(ok=ok, got=code, shown=shown)
    return res


def show(case, r):
    return f'{"ok" if r["ok"] else "WRONG"}   {case.name} [{case.tag}]: exit {r["got"]} (must be {case.want}): {r["shown"]}'


def main():
    all_cases = cases()
    names = [c.name for c in all_cases]
    if len(set(names)) != len(names):
        print('POLICY CHECK TEST FAIL: two cases share a name')
        return 1
    if not all_cases:
        print('POLICY CHECK TEST FAIL: no case ran')
        return 1
    by_name = {c.name: c for c in all_cases}
    bad = []
    with tempfile.TemporaryDirectory(prefix='policy-check-') as folder:
        for case in all_cases:
            case.materialize(folder)

        # The real checker: every case right.
        clean = run_all(all_cases, '')
        for case in all_cases:
            print(show(case, clean[case.name]))
        wrong = sorted(n for n, r in clean.items() if not r['ok'])
        counts = {k: sum(1 for c in all_cases if c.want == k) for k in (0, 1, 2)}
        print(f'## real checker: {len(all_cases)} cases ({counts[0]} pass, {counts[1]} fail, {counts[2]} stop), '
              f'{len(wrong)} wrong')
        if wrong:
            bad.append(f'the real checker got {len(wrong)} cases wrong: {", ".join(wrong)}')

        # The command line gives what main() gives: one case of each exit code, and a usage case.
        for name in ('pass-no-root-login', 'usual-form', 'unknown-statement', 'usage-no-terminal-type'):
            case = by_name[name]
            p = subprocess.run([sys.executable, '-I', CHECKER, *case.args], capture_output=True, text=True)
            code, output = call(case.args, '')
            same = p.returncode == code and p.stdout == output and not p.stderr
            ok, shown = judge(case, p.returncode, p.stdout)
            print(f'{"ok" if ok and same else "WRONG"}   command line {name}: exit {p.returncode} (must be {case.want})'
                  f'{"" if same else ", differs from main()"}: {shown}')
            if not (ok and same):
                bad.append(f'the command line on {name} is not right or differs from main()')

        # The controls.
        tags = {}
        for c in all_cases:
            tags.setdefault(c.tag, set()).add(c.name)
        print('cases per tag: ' + ', '.join(f'{t} {len(tags[t])}' for t in sorted(tags)))
        summary = []
        for rule in list(policy_check.CHECKS):
            res = run_all(all_cases, rule)
            wrong = {n for n, r in res.items() if not r['ok']}
            passed = sorted(n for n in wrong if res[n]['got'] == 0)
            expect = tags.get(rule, set())
            problems = []
            if not expect:
                problems.append(f'no case is tagged {rule}')
            if wrong != expect:
                problems.append(f'wrong cases {sorted(wrong)} are not exactly the {rule} cases {sorted(expect)}')
            if not passed and rule not in NEEDS_NO_SOLE_CASE:
                problems.append('no case passed outright, so nothing shows this rule is needed')
            print(f'## {rule} switched off: {len(wrong)} wrong of {len(res)}')
            for n in sorted(wrong):
                print('   ' + show(by_name[n], res[n]))
            for p in problems:
                bad.append(f'{rule}: {p}')
                print(f'   PROBLEM: {p}')
            summary.append(f'{rule:15} {len(expect):3} cases tagged, {len(wrong):3} wrong, {len(passed):3} passed '
                           f'outright' + (f' ({", ".join(passed)})' if passed else ''))
        must_fail = {c.name for c in all_cases if c.want != 0}
        not_fail = {c.name for c in all_cases if c.want != 1}
        for broken, expect, what in (('always-exit-0', must_fail, 'must exit 1 or 2'),
                                     ('always-exit-1', not_fail, 'must exit 0 or 2')):
            res = run_all(all_cases, broken)
            wrong = {n for n, r in res.items() if not r['ok']}
            print(f'## {broken}: {len(wrong)} wrong of {len(res)} ({len(expect)} cases {what})')
            for n in sorted(wrong):
                print('   ' + show(by_name[n], res[n]))
            if not expect or wrong != expect:
                bad.append(f'{broken}: the wrong cases are not exactly the cases that {what}')
                print(f'   PROBLEM: the wrong cases are not exactly the cases that {what}')
            summary.append(f'{broken:15} {len(expect):3} cases {what}, {len(wrong):3} wrong')

    print('## summary')
    print(f'cases: {len(all_cases)} ({counts[0]} pass, {counts[1]} fail, {counts[2]} stop)')
    for s in summary:
        print(s)
    for b in bad:
        print(f'PROBLEM: {b}')
    print('POLICY CHECK TEST FAIL' if bad else 'POLICY CHECK TEST PASS')
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main())
