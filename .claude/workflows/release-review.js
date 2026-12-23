// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// .claude/workflows/release-review.js

// Sharded adversarial review and audit of a release candidate.
//
// The pre-merge review of every pull request read each PR's own lines; this
// workflow reviews what none of them saw, the composition of the merged PRs
// between the previous release tag and the candidate head
// (docs/conventions.md § Release Production says when it runs and what
// follows from it). It runs once per release, before the version bump; it is
// not run again over the fixes. Its reviewers report defects only
// (docs/conventions.md § Findings).
//
// Scope reads the range, its first-parent units (one per merged PR), each
// unit's files, and the open Issues from `cargo xtask release-scope`
// (xtask/README.md), never from an agent's own reading of git, and no model
// reproduces them: the command writes them as data scripts this script loads
// itself with `workflow({scriptPath})` (`load_scope` below), one agent
// returning only the index's path. The script recomputes the digest the scope
// carries and checks every list against its count and digest. A scope that does
// not match, its units against the range's first-parent commits included, ends
// the run with an error in every mode, before any plan or verdict.
// Review runs one `pr-reviewer` per shard of the
// code files two or more units touched (no other code file is reviewed line by
// line), one lens over every Markdown document and instruction file the range
// touched, and the whole-range lenses, in parallel. Verify puts every defect
// that can block (one no open Issue names) to two independent refuters once
// every reviewer has returned; the reality refuter also judges whether the
// defect was already present at the previous release, which sets it apart as
// predating the range. A defect an open Issue names is a known issue and
// takes no refuters. Audit runs the `release-auditor` with the known-issue
// candidates. Synthesize renders one report and drafts the release notes from
// docs/releases/TEMPLATE.md. The script computes the verdict line itself:
// `RELEASE BLOCKED` when a reviewer failed, a confirmed defect stands that no
// open Issue names and that does not predate the range, or the audit fails;
// `RELEASE READY` otherwise. The confirmed
// defects go to the maintainer as one list, each with a recommendation.
//
// The ledger is the union of the saved run records of the range's PRs and of
// this release's own runs; reviewers read it with `cargo xtask review-ledger
// --release` (xtask/README.md), and a finding an entry states at a hunk
// unchanged since the run the entry names, when that run resolves in the
// clone, is listed, not counted.
//
// args: { mode: 'scope' | 'full' | 'audit', from: string, version: string,
//         host_runs?: string, max_agents?: number, tree?: string }
//   from         the previous release tag (or any commit) the range starts at.
//   version      the target version `X.Y.Z`; `vX.Y.Z` must be the current
//                milestone (docs/conventions.md § Milestones).
//   mode 'full'  reviews the whole range `from..HEAD` and audits it.
//   mode 'scope' stops after Scope and returns the agent plan, its agent
//                count before verification, and sample prompts (the scope's
//                agent only: the one that runs `cargo xtask release-scope`).
//   mode 'audit' runs the release audit alone at the head (Release Production
//                step 5): Scope, then the `release-auditor`.
//   host_runs    path of the release host-run report; the audit requires it
//                once the head carries the version bump.
//   max_agents   the ceiling of the plan (default 250): every agent but the
//                refuters. A run whose plan exceeds it stops before it
//                reviews. Verification is outside it: the total is the plan
//                plus two agents per defect that can block, which no plan
//                can know (fewer when that would pass the runtime's own
//                limit, RUNTIME_AGENTS below); the report's last line states
//                the agents used.
//   tree         scope mode only: the absolute path of the working tree the
//                scope is read in, instead of the session's. It lets a branch
//                that changes this script or `cargo xtask release-scope` run
//                its scope before it merges.
//
// The agent types below resolve from the definitions the session loaded at its
// start, so the session that runs this workflow must have started after
// `.claude/agents/pr-reviewer.md`, `release-verifier.md` and
// `release-auditor.md` were on the checked-out branch. A change to this script alone needs no new session: the
// call names it by `scriptPath`.
//
// Every stage takes the diff from the local tree (`git diff`), never from
// `gh pr diff` or the `files` field of `gh pr view`, which GitHub caps.

export const meta = {
    name: 'release-review',
    description: 'Sharded review and audit of a release candidate; drafts the release notes',
    whenToUse:
        'Once the milestone is ready to close, per docs/conventions.md § Release Production',
    phases: [
        { title: 'Scope', detail: 'list the range, its PRs and files; count the agents' },
        { title: 'Review', detail: 'multi-PR code shards, the documents lens, range lenses' },
        { title: 'Verify', detail: 'two independent refuters per defect that can block' },
        { title: 'Audit', detail: 'release-auditor, given the known-issue candidates' },
        { title: 'Synthesize', detail: 'report and notes draft; verdict computed by the script' },
    ],
}

// ─── Arguments ───

const MODES = ['full', 'scope', 'audit']
const text_arg = (v) => (typeof v === 'string' && v.trim() ? v.trim() : null)
const MODE = args && MODES.includes(args.mode) ? args.mode : null
const FROM = args ? text_arg(args.from) : null
const VERSION = args ? text_arg(args.version) : null
const HOST_RUNS = args ? text_arg(args.host_runs) : null
const TREE = args ? text_arg(args.tree) : null
const DEFAULT_MAX_AGENTS = 250
const MAX_AGENTS =
    args && Number.isInteger(args.max_agents) && args.max_agents > 0
        ? args.max_agents
        : DEFAULT_MAX_AGENTS

if (MODE === null) return { error: "args.mode must be 'full', 'scope', or 'audit'" }
if (FROM === null) return { error: 'args.from must name the previous release tag' }
if (VERSION === null || !/^[0-9]+\.[0-9]+\.[0-9]+$/.test(VERSION)) {
    return { error: 'args.version must be the target version X.Y.Z' }
}
if (TREE !== null && (MODE !== 'scope' || !TREE.startsWith('/'))) {
    return { error: 'args.tree is an absolute path, and only scope mode takes it' }
}

const TAG = 'v' + VERSION

// ─── Tunables ───

const MAX_SHARD_FILES = 6 // files per shard reviewer
const MAX_SHARD_LINES = 500 // changed lines per shard reviewer
const DEDUP_LINE_SLACK = 3 // lines apart at which two findings in one file are one
const VERIFY_LENSES = ['reality', 'authority']
// Agents a full run makes after Verify: audit, synthesize, and notes.
const AFTER_VERIFY = 3
// The most agents the Workflow runtime starts in one run, as the harness's
// `workflow-authoring` skill states it. When the plan plus two refuters per
// defect would pass it, a pair of refuters takes several defects. SPARE_AGENTS
// of them stay unused, since a script cannot see what the runtime has counted
// and the agents after Verify must start.
const RUNTIME_AGENTS = 1000
const SPARE_AGENTS = 20
// The sections release-auditor's Output lists; the audit must return each.
const AUDIT_SECTION_NAMES = [
    'milestone state', 'version', 'release notes', 'known issues', 'host runs',
]
// A generated file: no reviewer reads it for composition.
const SKIPPED_FILES = ['Cargo.lock']
// Read-only agent types. The investigator's brief pins a cheaper model for the
// bounded jobs (scope, refute, render, draft); the reviewers run on the model
// pr-reviewer.md pins.
const INVESTIGATOR = 'release-verifier'
const REVIEWER = 'pr-reviewer'
const AUDITOR = 'release-auditor'

// ─── Schemas ───

const PATH_DESCRIPTION =
    'Repository-relative path, exactly as `git diff --name-only` prints it: no leading `./`, ' +
    'no absolute prefix.'
const PATHS = { type: 'array', items: { type: 'string', description: PATH_DESCRIPTION } }

// What the scope's one agent returns: the index path the command prints, or
// the command's error.
const LOCATE_SCHEMA = {
    type: 'object',
    required: ['path', 'error'],
    properties: {
        path: {
            type: 'string',
            description: 'The `path` field the command printed, exactly; empty when it failed.',
        },
        error: {
            type: 'string',
            description: 'The command\'s error message when it failed; empty otherwise.',
        },
    },
}

const FINDING_SCHEMA = {
    type: 'object',
    required: [
        'file', 'line', 'ledger', 'issue', 'prs', 'authority', 'claim', 'evidence', 'fix',
    ],
    properties: {
        file: { type: 'string', description: PATH_DESCRIPTION },
        line: { type: 'integer', description: '1-based line at the head the defect anchors to.' },
        ledger: {
            type: 'boolean',
            description:
                'A ledger entry already states this defect, and the hunk it anchors to is ' +
                'unchanged since the run the entry names (false when that hunk changed or that ' +
                'run does not resolve in the clone).',
        },
        issue: {
            type: 'integer',
            description:
                'The open Issue that already names this defect, when one does (0 otherwise): ' +
                'its body states it, it is an item of a rolling Issue, or an Issue comment ' +
                'lists it.',
        },
        prs: {
            type: 'array',
            items: { type: 'integer' },
            description: 'The PRs of the range whose changes make up the defect (empty when none).',
        },
        authority: {
            type: 'string',
            description: 'The contract, document section, or behaviour the location breaks.',
        },
        claim: { type: 'string' },
        evidence: { type: 'string', description: 'Cites file:line.' },
        fix: { type: 'string' },
    },
}

const FINDINGS_SCHEMA = {
    type: 'object',
    required: ['findings'],
    properties: { findings: { type: 'array', items: FINDING_SCHEMA } },
}

const VERDICT_SCHEMA = {
    type: 'object',
    required: ['defect', 'refuted', 'predates', 'confidence', 'evidence'],
    properties: {
        defect: { type: 'integer', description: 'The number the prompt gives the defect.' },
        refuted: { type: 'boolean' },
        predates: {
            type: 'boolean',
            description:
                'The defect was already present at the previous release. Always false when ' +
                'the prompt does not ask.',
        },
        confidence: { enum: ['high', 'medium', 'low'] },
        evidence: { type: 'string' },
    },
}

const VERDICTS_SCHEMA = {
    type: 'object',
    required: ['verdicts'],
    properties: {
        verdicts: {
            type: 'array',
            items: VERDICT_SCHEMA,
            description: 'One verdict per defect of the prompt.',
        },
    },
}

const AUDIT_SCHEMA = {
    type: 'object',
    required: ['verdict', 'sections', 'known_issues'],
    properties: {
        verdict: { enum: ['AUDIT PASS', 'AUDIT FAIL'] },
        sections: {
            type: 'array',
            items: {
                type: 'object',
                required: ['name', 'verdict', 'items'],
                properties: {
                    name: { type: 'string' },
                    verdict: { enum: ['PASS', 'FAIL'] },
                    items: { type: 'array', items: { type: 'string' } },
                },
            },
        },
        known_issues: {
            type: 'array',
            description: 'The known-issue entries the audit\'s known-issues section establishes.',
            items: {
                type: 'object',
                required: ['number', 'title', 'summary'],
                properties: {
                    number: { type: 'integer' },
                    title: { type: 'string' },
                    summary: { type: 'string', description: 'One sentence: the shipped defect.' },
                },
            },
        },
    },
}

const REPORT_SCHEMA = {
    type: 'object',
    required: ['report'],
    properties: { report: { type: 'string' } },
}

const NOTES_SCHEMA = {
    type: 'object',
    required: ['notes'],
    properties: {
        notes: { type: 'string', description: 'The whole draft of docs/releases/v<X.Y.Z>.md.' },
    },
}

// ─── Helpers ───

let agent_calls = 0
const failed_review = [] // shard and lens reviewers that returned nothing: unreviewed composition
const failed_other = [] // auditor, renderer, notes, and verifier failures

function run(prompt, opts) {
    agent_calls += 1
    return agent(prompt, opts)
}

const NESTED = ['core', 'services', 'runtime', 'abi', 'shared', 'apps']

function component_of(path) {
    const parts = path.split('/')
    return NESTED.includes(parts[0]) && parts.length > 2 ? parts[0] + '/' + parts[1] : parts[0]
}

// Group the files by component and cut each group into shards of at most
// MAX_SHARD_FILES files and about MAX_SHARD_LINES changed lines. A file is
// never split, so a file whose own range diff exceeds MAX_SHARD_LINES is a
// shard of its own at that size: its reviewer reads one file whole, which the
// composition question needs. Group order follows the order in which
// `release-scope` prints the range files, so the same scope yields the same
// shards on resume.
function shards_of(files) {
    const groups = new Map()
    for (const f of files) {
        const c = component_of(f.path)
        if (!groups.has(c)) groups.set(c, [])
        groups.get(c).push(f)
    }
    const shards = []
    for (const [component, list] of groups) {
        const sorted = [...list].sort((a, b) => b.changed - a.changed || (a.path < b.path ? -1 : 1))
        let current = []
        let lines = 0
        const cut = () => {
            if (current.length) shards.push({ component, files: current })
            current = []
            lines = 0
        }
        for (const f of sorted) {
            const full = current.length >= MAX_SHARD_FILES || lines + f.changed > MAX_SHARD_LINES
            if (current.length && full) cut()
            current.push(f)
            lines += f.changed
        }
        cut()
    }
    const per_component = new Map()
    for (const s of shards) {
        per_component.set(s.component, (per_component.get(s.component) || 0) + 1)
    }
    const seen_component = new Map()
    for (const s of shards) {
        const index = (seen_component.get(s.component) || 0) + 1
        seen_component.set(s.component, index)
        s.index = index
        s.count = per_component.get(s.component)
        s.label = 'review:' + s.component + (s.count > 1 ? '#' + index : '')
    }
    return shards
}

const bullets = (items, render) => (items.length ? items.map(render).join('\n') : '- (none)')
const short = (sha) => sha.slice(0, 8)

// ─── Phase: Scope ───

phase('Scope')

// The digest `cargo xtask release-scope` prints: FNV-1a 64 over a sequence of
// fields, each its UTF-8 bytes and then a NUL byte, as 16 hex digits. The
// self-test digests the vector the command's test
// `the_digest_of_the_shared_vector_is_pinned` digests and pins the same value,
// so the two implementations cannot drift apart unnoticed.
const FNV_OFFSET = BigInt('0xcbf29ce484222325')
const FNV_PRIME = BigInt('0x100000001b3')
const MASK_64 = BigInt('0xffffffffffffffff')

function utf8(s) {
    const out = []
    for (const ch of s) {
        const c = ch.codePointAt(0)
        if (c < 0x80) out.push(c)
        else if (c < 0x800) out.push(0xc0 | (c >> 6), 0x80 | (c & 63))
        else if (c < 0x10000) {
            out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63))
        } else {
            out.push(0xf0 | (c >> 18), 0x80 | ((c >> 12) & 63), 0x80 | ((c >> 6) & 63),
                0x80 | (c & 63))
        }
    }
    return out
}

function digest(fields) {
    let h = FNV_OFFSET
    for (const field of fields) {
        for (const b of [...utf8(String(field)), 0]) h = ((h ^ BigInt(b)) * FNV_PRIME) & MASK_64
    }
    return h.toString(16).padStart(16, '0')
}

if (digest(['seraph', '', 'é→1']) !== 'cd2f6e72302ab053') {
    return { error: 'the script\'s digest does not match the one cargo xtask release-scope prints' }
}

// The fields each object is digested over, in the command's order.
const file_fields = (f) => [f.path, f.changed, f.at_head, f.kind]
const unit_fields = (u) => [
    u.sha, u.pr, u.title, u.files.length, ...u.files,
    u.own_paths.length, ...u.own_paths.flat(),
]
const issue_fields = (i) => [i.number, i.title]
const list_digest = (name, items, fields) => digest([name, ...items.flatMap(fields)])
const summary_digest = (s) =>
    digest([
        'summary', s.from, s.head, s.from_sha, s.repo_root, s.tree_at_head, s.from_ancestor,
        s.version_at_head, s.version_at_from,
        s.range_file_count, s.range_files_digest,
        s.unit_count, s.units_digest,
        s.open_issue_count, s.open_issues_digest,
        s.unit_file_entries, s.milestones.length, ...s.milestones,
    ])

const SCOPE_COMMAND = 'cargo xtask release-scope --from ' + FROM

const SCOPE_PROMPT = [
    'Scope the release candidate for ' + TAG + ': the range from `' + FROM + '` to the ' +
        'checked-out head.',
    '',
    'Run `' + (TREE ? 'cd ' + TREE + ' && ' : '') + SCOPE_COMMAND + '` at the working tree ' +
        'root. It writes the scope to files and prints one JSON object on standard output ' +
        '(cargo\'s progress goes to standard error). Return its `path` field exactly as ' +
        'printed, and `error` empty. Run no other command, and do not open the files. When the ' +
        'command fails, return its error message as `error` and `path` empty.',
    '',
    'Structured output only.',
].join('\n')

// The scope reaches this script without passing through a model. The runtime
// gives a script no file or process access; its one read of a file is
// `workflow({scriptPath})`, which runs a script file of at most 524288 bytes
// and returns the value it returns. `cargo xtask release-scope` writes the
// scope as such data scripts under `<repo_root>/target/xtask/release-scope/`,
// each under that limit: parts `scope-<digest>.<k>.js` returning `{ part, text
// }`, whose texts joined in order are the scope as JSON, and the index
// `scope-<digest>.js` returning `{ digest, parts }`, written last; it then
// removes every other scope's files, so no index an earlier call left remains.
// One agent runs the command and returns only the index's path; the script
// derives each part's path from it, loads every file, parses the joined text,
// and accepts the scope only when its recomputed digest matches the digest the
// files are named by and it was read for this call's `--from`. A transport
// failure (no result, a path that is not an index, a file that does not load,
// parts that do not join, a digest mismatch, a scope of other arguments) is
// asked again, up to SCOPE_ATTEMPTS attempts in all; a failed command ends the
// stage at once, since running it again fails the same way. A stage that fails
// names each attempt and its reason.
const SCOPE_ATTEMPTS = 3
const SCOPE_INDEX = /^(\/.*)\/target\/xtask\/release-scope\/scope-([0-9a-f]{16})\.js$/

async function load_scope(prompt, intact) {
    const reasons = []
    for (let attempt = 1; attempt <= SCOPE_ATTEMPTS; attempt++) {
        const label = attempt === 1 ? 'scope' : 'scope:retry' + (attempt - 1)
        const out = await run(prompt, {
            agentType: INVESTIGATOR, label, phase: 'Scope', schema: LOCATE_SCHEMA,
        }).catch(() => null)
        const failed = out && String(out.error).trim() !== ''
        const why = !out
            ? 'no result'
            : failed
                ? 'the command failed: ' + String(out.error).slice(0, 600)
                : await read_scope_files(String(out.path).trim(), intact)
        if (why && typeof why === 'object') return { scope: why.scope }
        reasons.push('attempt ' + attempt + ': ' + why)
        log(label + ': ' + why + (failed || attempt === SCOPE_ATTEMPTS ? '' : '; asking again'))
        if (failed) break
    }
    return {
        error: 'the scope did not arrive (' + reasons.length + ' attempt' +
            (reasons.length === 1 ? '' : 's') + ': ' + reasons.join('; ') + '); nothing was ' +
            'reviewed',
    }
}

// The scope the index at `path` names, as `{ scope }`, or why it is not one;
// `intact` returns why a loaded scope is not this call's, or null.
async function read_scope_files(path, intact) {
    const m = SCOPE_INDEX.exec(path)
    if (!m) return 'the returned path is not a scope index: ' + path.slice(0, 300)
    const load = (file) => workflow({ scriptPath: file }).then(
        (v) => ({ v }),
        (e) => ({ e: String((e && e.message) || e).slice(0, 300) }),
    )
    const index = await load(path)
    if (index.e) return 'the index did not load: ' + index.e
    const parts = index.v && index.v.parts
    if (!index.v || index.v.digest !== m[2] || !Number.isInteger(parts) || parts < 1) {
        return 'the index ' + path + ' is not the scope\'s'
    }
    const texts = []
    for (let k = 1; k <= parts; k++) {
        const part = await load(path.replace(/\.js$/, '.' + k + '.js'))
        if (part.e) return 'part ' + k + ' of ' + parts + ' did not load: ' + part.e
        if (!part.v || part.v.part !== k || typeof part.v.text !== 'string') {
            return 'part ' + k + ' of ' + parts + ' is not the scope\'s'
        }
        texts.push(part.v.text)
    }
    let scope = null
    try {
        scope = JSON.parse(texts.join(''))
    } catch (e) {
        return 'the ' + parts + ' parts do not join into the scope'
    }
    if (!scope || scope.digest !== m[2]) return 'the scope does not match its digest'
    const wrong = intact(scope)
    if (wrong) return wrong
    if (scope.repo_root.replace(/\/+$/, '') !== m[1]) {
        return 'the scope of ' + scope.repo_root + ' was written under ' + m[1]
    }
    return { scope }
}

const loaded = await load_scope(SCOPE_PROMPT, (s) =>
    s.digest !== summary_digest(s)
        ? 'the scope does not match its digest'
        : s.from !== FROM
            ? 'the scope was read for --from ' + s.from + ', not ' + FROM
            : null)
if (loaded.error) return { error: loaded.error }
const summary = loaded.scope
if (TREE && summary.repo_root.replace(/\/+$/, '') !== TREE.replace(/\/+$/, '')) {
    return { error: 'the scope was read in ' + summary.repo_root + ', not in ' + TREE }
}
const units = summary.units
const range_files = summary.range_files
const open_issues = summary.open_issues
const range = FROM + ' (' + summary.from_sha + ')..' + summary.head

// A short, empty, or altered list is an error: each list must hold the
// summary's count and digest to the summary's digest of the whole list, which
// the command computed from git and gh. The units are the range's first-parent
// commits, in their order, each with every file its own diff names as its path
// at the head, and the path in the unit of each file a later unit renamed.
const unit_entry_count = units.reduce((n, u) => n + u.files.length, 0)
if (
    units.length !== summary.unit_count ||
    list_digest('units', units, unit_fields) !== summary.units_digest
) {
    return {
        error: 'the scope\'s units do not match the ' + summary.unit_count + ' first-parent ' +
            'commits of ' + range + ': ' + units.length + ' units arrived, or a commit or its ' +
            'files differ; no plan was made',
    }
}
if (unit_entry_count !== summary.unit_file_entries) {
    return {
        error: 'the scope\'s units hold ' + unit_entry_count + ' files of ' +
            summary.unit_file_entries + '; the shard rule cannot be applied',
    }
}
if (
    range_files.length !== summary.range_file_count ||
    list_digest('files', range_files, file_fields) !== summary.range_files_digest
) {
    return {
        error: 'the scope returned ' + range_files.length + ' range files for a range of ' +
            summary.range_file_count + ' files, or a file differs',
    }
}
if (
    open_issues.length !== summary.open_issue_count ||
    list_digest('issues', open_issues, issue_fields) !== summary.open_issues_digest
) {
    return {
        error: 'the scope returned ' + open_issues.length + ' open Issues of ' +
            summary.open_issue_count + ', or an Issue differs',
    }
}

const scope = {
    head: summary.head,
    from_sha: summary.from_sha,
    repo_root: summary.repo_root,
    tree_at_head: summary.tree_at_head,
    from_ancestor: summary.from_ancestor,
    range_files,
    range_file_count: summary.range_file_count,
    units,
    unit_file_entries: summary.unit_file_entries,
    version_at_head: summary.version_at_head,
    version_at_from: summary.version_at_from,
    milestones: summary.milestones,
    open_issues,
}
const scope_agents = agent_calls
if (!scope.tree_at_head) {
    return { error: 'The working tree is not clean, or not checked out at ' + scope.head + '.' }
}
if (!scope.from_ancestor) {
    return { error: FROM + ' (' + scope.from_sha + ') is not an ancestor of ' + scope.head }
}
if (scope.range_file_count === 0) return { error: 'the range ' + range + ' is empty' }

// The current milestone is the lowest-versioned open one (docs/conventions.md
// § Milestones); the run reviews the release that milestone names.
const version_key = (t) => t.slice(1).split('.').map(Number)
const by_version = (a, b) => {
    const x = version_key(a)
    const y = version_key(b)
    return x[0] - y[0] || x[1] - y[1] || x[2] - y[2]
}
const current_milestone =
    scope.milestones.filter((t) => /^v[0-9]+\.[0-9]+\.[0-9]+$/.test(t)).sort(by_version)[0] || null
if (current_milestone !== TAG) {
    return {
        error: 'args.version ' + VERSION + ' does not name the current milestone (' +
            (current_milestone || 'none open') + ')',
    }
}

// Every path a reviewer returns joins by string equality below, so normalize
// the forms an agent may emit despite the schema description.
const root_prefix = scope.repo_root.replace(/\/+$/, '') + '/'
const normalize = (p) => {
    let s = String(p).trim()
    if (s.startsWith(root_prefix)) s = s.slice(root_prefix.length)
    while (s.startsWith('./')) s = s.slice(2)
    return s
}

const unit_label = (u) => (u.pr ? '#' + u.pr : short(u.sha))
const unit_line = (u) => '- ' + unit_label(u) + ' (merge ' + short(u.sha) + ') ' + u.title
const bumped = scope.version_at_head === VERSION
const issue_title = (n) => (scope.open_issues.find((i) => i.number === n) || {}).title || ''
const open_issue_numbers = new Set(scope.open_issues.map((i) => i.number))

// ─── The audit (every mode but scope) ───

// The known-issue candidates: in a full run, the defects an open Issue names
// (a defect that predates the range has no Issue yet, so it is not one); in
// audit mode, the Known Issues the release notes at the head list, which
// record the maintainer's decision on the full run's list.
const audit_prompt = (candidates) => [
    'Release audit for ' + TAG + ' (mode ' + MODE + '): previous release ' + FROM + ' (' +
        scope.from_sha + '), candidate head ' + scope.head + '.',
    'Workspace version at the head ' + scope.version_at_head + ', at the previous release ' +
        scope.version_at_from + '; the head ' + (bumped ? 'carries' : 'predates') +
        ' the bump to ' + VERSION + '.',
    'Release host-run report: ' + (HOST_RUNS ? '`' + HOST_RUNS + '`.' : 'none given.'),
    MODE === 'audit'
        ? 'Known-issue candidates: the entries of the Known Issues section of ' +
            '`docs/releases/' + TAG + '.md` at the head, which records the maintainer\'s ' +
            'decision on the release review\'s list.'
        : 'Known-issue candidates of the review (an open Issue names each defect):\n' +
            bullets(candidates, (k) => '- #' + k.number + ': ' + k.summary),
    'Units of the range:',
    bullets(scope.units, unit_line),
    '',
    'Run your audit per your brief, every section, and fill the structured schema. Structured ' +
        'output only.',
].join('\n')

async function run_audit(candidates) {
    const result = await run(audit_prompt(candidates), {
        agentType: AUDITOR, label: 'audit', phase: 'Audit', schema: AUDIT_SCHEMA,
    }).catch(() => null)
    if (!result) {
        failed_other.push('audit')
        log('audit: no result (agent failed or was stopped)')
    } else {
        log('audit: ' + result.verdict)
    }
    return result
}

function audit_outcome(audit) {
    const present = (name) =>
        audit.sections.some((s) => s.name.toLowerCase().includes(name.toLowerCase()))
    const missing = audit ? AUDIT_SECTION_NAMES.filter((n) => !present(n)) : []
    const failed =
        !audit || missing.length > 0 || audit.verdict === 'AUDIT FAIL' ||
        audit.sections.some((s) => s.verdict === 'FAIL')
    const notes = []
    if (!audit) notes.push('The auditor returned no result; treated as AUDIT FAIL.')
    if (missing.length) {
        notes.push('The audit lacks the sections ' + missing.join(', ') +
            '; treated as AUDIT FAIL.')
    }
    return { failed, verdict: failed ? 'AUDIT FAIL' : 'AUDIT PASS', notes }
}

if (MODE === 'audit') {
    phase('Audit')
    const audit = await run_audit([])
    const outcome = audit_outcome(audit)
    const verdict = outcome.failed ? 'RELEASE BLOCKED' : 'RELEASE READY'
    const sections = audit
        ? audit.sections.map((s) => '## ' + s.name + ': ' + s.verdict + '\n\n' +
            bullets(s.items, (i) => '- ' + i)).join('\n\n')
        : '(no audit result)'
    const notes = outcome.notes.length ? '\n' + outcome.notes.join('\n') + '\n' : ''
    return {
        verdict,
        audit_verdict: outcome.verdict,
        report: '# Release audit: ' + TAG + '\n\n' + sections + '\n\n' + verdict + '\n' +
            outcome.verdict + '\n' + notes,
        audit,
        stats: {
            mode: MODE, version: VERSION, from: FROM, from_sha: scope.from_sha, head: scope.head,
            bumped, agents: agent_calls, failed: [...failed_other],
        },
    }
}

// ─── Plan ───

// The shard rule: a code file is reviewed line by line only when two or more
// units of the range touched it. The units of a file are the first-parent
// commits whose own diff (`<sha>^1..<sha>`) names it, under its path at the
// head or a path the range later renamed to it (the scope writes each unit's
// files as their paths at the head). A Markdown file, a
// document or an instruction file under `.claude/` or `.github/`, is read by
// the documents lens instead; a rules file that is not Markdown (a CI
// workflow, this script, the settings) is code and is sharded.
const is_document = (f) => f.path.toLowerCase().endsWith('.md')
const touched_by = new Map()
for (const u of scope.units) {
    for (const p of u.files) {
        if (!touched_by.has(p)) touched_by.set(p, [])
        touched_by.get(p).push(u)
    }
}
const multi = [...touched_by.entries()].filter(([, us]) => us.length >= 2).map(([p]) => p)
const skipped = { absent: [], unchanged: [], generated: [], document: [] }
const shard_files = []
for (const p of multi) {
    const f = scope.range_files.find((r) => r.path === p)
    if (!f) skipped.unchanged.push(p)
    else if (!f.at_head) skipped.absent.push(p)
    else if (SKIPPED_FILES.includes(p.split('/').pop())) skipped.generated.push(p)
    else if (is_document(f)) skipped.document.push(p)
    else shard_files.push({ ...f, units: touched_by.get(p) })
}
for (const [why, list] of Object.entries(skipped)) {
    if (list.length) log('multi-PR files not sharded (' + why + '): ' + list.length)
}
const shards = shards_of(shard_files)

const lens_has_code = scope.range_files.some((f) => f.kind === 'code')
const documents = scope.range_files.filter((f) => f.at_head && is_document(f)).map((f) => f.path)

// ─── Prompts ───

const HEAD_LINE =
    'Scope: release candidate ' + TAG + '. The range runs from the previous release ' + FROM +
    ' (' + scope.from_sha + ') to the head ' + scope.head + ', at which the working tree is ' +
    'checked out; `git diff ' + scope.from_sha + ' ' + scope.head + '` is the range diff, and a ' +
    'PR\'s own change is `git diff <merge>^1 <merge>` (never `gh pr diff`, which GitHub caps). ' +
    'Every PR of the range passed its own pre-merge review; this review looks for what no ' +
    'single PR\'s review could see. Report defects only (docs/conventions.md § Findings): ' +
    'wrong or unsafe behaviour, a broken contract between components, or a document statement ' +
    'that would make its reader write wrong code. Report nothing else.'

const ISSUES_BLOCK = [
    'Open Issues. Set `issue` on a defect one of them already names: its body states it, it ' +
        'is an item of a rolling Issue (title `<scope>: defects found by review`), or a ' +
        'comment on the Issue lists it. Read the body and comments of any Issue whose title ' +
        'matches the area; 0 otherwise.',
    bullets(scope.open_issues, (i) => '- #' + i.number + ' ' + i.title),
].join('\n')

const LEDGER_COMMAND = 'cargo xtask review-ledger --release ' + VERSION + ' --from ' + FROM

// The names a file of the range had in the diffs of the units that changed it
// before a later unit renamed it. A PR's own review, and so its ledger entries,
// name the file as that PR's diff does.
const earlier_names = new Map()
for (const u of scope.units) {
    for (const [at_head, own] of u.own_paths) {
        if (!earlier_names.has(at_head)) earlier_names.set(at_head, [])
        const names = earlier_names.get(at_head)
        if (!names.includes(own)) names.push(own)
    }
}
const names_before = (path) => earlier_names.get(path) || []

const ledger_note = (paths) =>
    '\nLedger: the findings the PRs\' own reviews and this release\'s earlier runs recorded or ' +
    'dropped, or that a decision settled, each with the head of the run that reported it. ' +
    (paths
        ? 'Read the entries for your files: `' + LEDGER_COMMAND + ' ' +
            paths.flatMap((p) => [p, ...names_before(p)]).map((p) => '--file ' + p).join(' ') +
            '`. '
        : 'Read the entries for the files you report on: `' + LEDGER_COMMAND +
            ' --file <path>`' +
            (earlier_names.size
                ? ', with one more `--file` for each earlier name listed below. '
                : '. ')) +
    'An entry under an earlier name of a file is an entry of that file. ' +
    'Report a defect an entry already states with `ledger` true when the hunk it anchors to ' +
    'is unchanged since the run the entry names (`git diff -M <run> ' + scope.head + ' -- ' +
    '<the entry\'s file> <file>`, which follows a rename); the workflow lists it and does not ' +
    'count it. Report it with `ledger` false when that hunk changed, or when `<run>` does not ' +
    'resolve.' +
    (paths || !earlier_names.size
        ? ''
        : '\n\nFiles the range renamed after a PR of it changed them, each with its earlier ' +
            'names:\n' +
            bullets([...earlier_names], ([p, names]) => '- ' + p + ': ' + names.join(', ')))

// A PR that changed a file under a name a later PR renamed: the name its own
// diff holds, which the shard's reviewer reads that PR's change under.
const own_path_note = (u, path) => {
    const pair = u.own_paths.find(([at_head]) => at_head === path)
    return pair ? ' as ' + pair[1] : ''
}

function shard_prompt(shard) {
    const units = []
    for (const f of shard.files) for (const u of f.units) if (!units.includes(u)) units.push(u)
    const paths = shard.files.map((f) => f.path)
    return [
        HEAD_LINE,
        '',
        'Your shard: ' + shard.component +
            (shard.count > 1 ? ' (' + shard.index + ' of ' + shard.count + ')' : '') +
            '. Two or more PRs of the range changed each file below. Read each file whole at ' +
            'the head and each PR\'s own change to it, and apply your brief (steps 3 to 7) to ' +
            'the file as the range left it. Look first for composition defects: one PR\'s ' +
            'change breaking an assumption another relies on, a later change leaving an ' +
            'earlier one\'s invariant or documented contract untrue, definitions in conflict, ' +
            'and a lock, ordering, or state rule two changes apply differently. Report every ' +
            'other defect in the file too, and name in `prs` the PRs whose changes make up ' +
            'each one. A PR listed `as <path>` made its change under that earlier name of the ' +
            'file, the name its own diff holds.',
        bullets(shard.files, (f) =>
            '- ' + f.path + ' (' + f.changed + ' changed lines in the range; ' +
                f.units.map((u) => unit_label(u) + own_path_note(u, f.path)).join(', ') + ')'),
        '',
        'PRs of these files:',
        bullets(units, unit_line),
        '',
        ISSUES_BLOCK,
        ledger_note(paths),
        '',
        'Other files belong to other reviewers: read them as callers or dependencies, and ' +
            'report on them only where such a read finds a defect.',
        'Fill the structured schema: one entry per defect. Structured output only.',
    ].join('\n')
}

const RANGE = '`git diff ' + scope.from_sha + ' ' + scope.head + '`'
const lenses = []

if (lens_has_code) {
    lenses.push({
        name: 'abi',
        body: () => [
            'Lens: agreement across the boundary over ' + RANGE + '.',
            'For every syscall, ABI type, constant, structure layout, IPC label, and wire ' +
                'message the range adds or changes, check that the ABI crates (`abi/`), the ' +
                'kernel (`core/kernel/`), `shared/syscall` and `shared/ipc`, the runtime ' +
                '(`runtime/`), and the services that use them agree at the head, and agree with ' +
                'the documents that state the contract (`core/kernel/docs/syscalls.md`, the ' +
                'ABI crates\' READMEs, the services\' IPC interface documents): numbers, ' +
                'argument order and widths, error codes, rights, and layouts. Check that every ' +
                'breaking change to a protocol bumped its version constant ' +
                '(docs/conventions.md § ABI / wire-protocol versions). Report each ' +
                'disagreement at the side that is wrong.',
        ],
    })
}

// One lens over every document and instruction file the range touched, in
// place of line-by-line shards of them: it reads the range's change to each
// and reports only a statement that would make its reader write wrong code.
if (documents.length) {
    lenses.push({
        name: 'documents',
        body: () => [
            'Lens: the documents and instruction files ' + RANGE + ' touched, read through the ' +
                'range\'s change to each (`git diff ' + scope.from_sha + ' ' + scope.head +
                ' -- <path>`) and the sections around it.',
            'Report a statement the range added or left standing that the code at the head ' +
                'contradicts and that would make its reader write wrong code (a syscall, ABI, ' +
                'IPC, command-line, or safety contract; a rule an instruction file states that ' +
                'its owning document contradicts), and a pair of statements two PRs of the ' +
                'range left in conflict on such a point. Do not report wording, layout, ' +
                '`## Summarized By` lists, or a statement that is merely incomplete; ' +
                '`cargo xtask lint-docs` checks what a script can decide.',
            '',
            'Documents:',
            bullets(documents, (d) => '- ' + d),
        ],
    })
}

if (lens_has_code) {
    lenses.push({
        name: 'unsafe',
        body: () => [
            'Lens: `unsafe` code over ' + RANGE + '.',
            'Find every `unsafe` block, `unsafe fn`, `unsafe impl`, and `unsafe extern` the ' +
                'range adds or changes. For each, check that the invariants the operation ' +
                'needs hold at the head, at the site and at every caller, including where ' +
                'another PR of the range changed a caller, a lock, a lifetime, or a layout the ' +
                'safety comment relies on (docs/coding-standards.md § Unsafe Code).',
        ],
    })
    lenses.push({
        name: 'limits-platform',
        body: () => [
            'Lens: the catalogues against the code over ' + RANGE + '.',
            'Read docs/limits.md and docs/platform-requirements.md in full. Report every bound ' +
                'the range adds or changes that docs/limits.md states with a value or location ' +
                'the code contradicts, and every CPU or platform feature the range starts or ' +
                'stops requiring that docs/platform-requirements.md states otherwise.',
        ],
    })
}

const lens_prompt = (lens) =>
    [
        HEAD_LINE, '', ...lens.body(), '', ISSUES_BLOCK, ledger_note(null), '',
        'Fill the structured schema: one entry per defect; name in `prs` the PRs whose changes ' +
            'make up each one. Structured output only.',
    ].join('\n')

// The agents the run makes before Verify (the scope's and the reviewers), and
// after it: the plan `max_agents` bounds. Verify adds two per defect that can
// block, outside that bound, a number no plan can know.
const review_agents = shards.length + lenses.length
const fixed_agents = scope_agents + review_agents + AFTER_VERIFY

const plan = {
    units: scope.units.length,
    unit_file_entries: scope.unit_file_entries,
    range_files: scope.range_files.length,
    multi_pr_files: multi.length,
    multi_pr_code_files: shard_files.length,
    skipped,
    shards: shards.map((s) => ({
        label: s.label,
        files: s.files.map((f) => ({
            path: f.path, changed: f.changed, prs: f.units.map(unit_label),
        })),
    })),
    lenses: lenses.map((l) => l.name),
    documents: documents.length,
    bumped,
    scope_agents,
    review_agents,
    agents_without_verify: fixed_agents,
    verify_agents_per_defect: VERIFY_LENSES.length,
    max_agents: MAX_AGENTS,
}

log(
    TAG + ' ' + MODE + ': ' + scope.units.length + ' units, ' + scope.range_files.length +
        ' range files, ' + shard_files.length + ' multi-PR code files in ' + shards.length +
        ' shards, ' + lenses.length + ' lenses; ' + fixed_agents + ' agents planned (ceiling ' +
        MAX_AGENTS + '); the total is the plan plus 2 per defect that can block',
)

if (MODE === 'scope') {
    return {
        plan,
        scope,
        sample_prompts: {
            shard: shards.length ? shard_prompt(shards[0]) : null,
            lens: lenses.length ? lens_prompt(lenses[0]) : null,
            audit: audit_prompt([]),
        },
    }
}

if (fixed_agents > MAX_AGENTS) {
    return {
        error: 'the run plans ' + fixed_agents + ' agents before verification, over the ' +
            'ceiling of ' + MAX_AGENTS + '; ask the maintainer, then run with a higher ' +
            'max_agents',
        plan,
    }
}

const refuter_pairs = Math.floor(
    (RUNTIME_AGENTS - SPARE_AGENTS - fixed_agents) / VERIFY_LENSES.length,
)
if (refuter_pairs < 1) {
    return {
        error: 'the run plans ' + fixed_agents + ' agents before verification, which leaves no ' +
            'pair of refuters of the ' + RUNTIME_AGENTS + ' agents the runtime allows one run',
        plan,
    }
}

// The prompt of one refuter over the defects `group` holds, numbered from 1.
function verify_prompt(group, lens) {
    const finding = [
        'Defects under test (release candidate ' + TAG + ', head ' + scope.head + '), each ' +
            'judged on its own, with one verdict each, `defect` being its number:',
        ...group.flatMap((f, i) => [
            '',
            'Defect ' + (i + 1),
            '- location: ' + f.file + ':' + f.line,
            ...(names_before(f.file).length
                ? ['- earlier names of the file in the range: ' + names_before(f.file).join(', ')]
                : []),
            '- PRs: ' + (f.prs.length ? f.prs.map((n) => '#' + n).join(', ') : '(none named)'),
            '- claim: ' + f.claim,
            '- cited authority: ' + f.authority,
            '- evidence: ' + f.evidence,
            '- proposed fix: ' + f.fix,
        ]),
    ].join('\n')
    const tree =
        'The working tree is checked out at the head; `git diff ' + scope.from_sha + ' ' +
        scope.head + '` is the range diff. A defect may be in code or in a document; an absence ' +
        '(a missing check or statement) is exhibited by the place where it should be.'
    if (lens === 'reality') {
        return [
            'You are an independent skeptic. Try to refute each review finding on the facts. ' +
                tree,
            '',
            finding,
            '',
            'Read the whole file at the location and every caller or dependency the claim ' +
                'depends on. refuted=true only with evidence that the defect does not exist as ' +
                'stated, that the code or document already handles the case, or that the ' +
                'evidence does not support the claim. refuted=false when you can point to the ' +
                'place that exhibits the defect, and also when you can neither confirm nor ' +
                'refute it; say so, with confidence low. Evidence must cite file:line. When the ' +
                'defect stands, also judge whether it was already present at the previous ' +
                'release ' + FROM + ': read the same place there (`git show ' + scope.from_sha +
                ':<path>`) and set predates=true when it exhibits the same defect. A path ' +
                'absent there may be a file the range renamed: before you judge, read the file ' +
                'under the name it had there, one of its earlier names above or the name ' +
                '`git diff --name-status -M -l0 ' + scope.from_sha + ' ' + scope.head +
                '` pairs it with. Structured output only.',
        ].join('\n')
    }
    return [
        'You are an independent skeptic. Try to refute each review finding on its authority. ' +
            tree,
        '',
        finding,
        '',
        'Read the cited authority in full. refuted=true only with quoted evidence that the ' +
            'authority does not say what the finding claims, that it is not binding here, that ' +
            'the location does not break it as claimed, or that what the finding describes is ' +
            'not a defect (docs/conventions.md § Findings: wrong or unsafe behaviour, a broken ' +
            'contract, or a document statement that would make its reader write wrong code). ' +
            'refuted=false when the location breaks it, and also when you can neither confirm ' +
            'nor refute it; say so, with confidence low. Return predates=false: that judgement ' +
            'is the reality refuter\'s. Structured output only.',
    ].join('\n')
}

// ─── Phase: Review ───

phase('Review')

const seen = []
const ledgered = []

// A later finding from another agent in the same file within DEDUP_LINE_SLACK
// lines is the same defect: the nearest such record keeps its claim and
// evidence and absorbs the later one, its PRs, and a later reporter's Issue.
// A record absorbs at most one finding per agent, so one agent's own adjacent
// findings stay distinct. A finding flagged as already in the ledger becomes a
// `ledgered` record, or joins the ledgered record at its anchor: listed, never
// verified or counted.
const nearest = (list, f, source) =>
    list
        .filter(
            (s) =>
                !s.sources.includes(source) && s.file === f.file &&
                Math.abs(s.line - f.line) <= DEDUP_LINE_SLACK,
        )
        .sort((a, b) => Math.abs(a.line - f.line) - Math.abs(b.line - f.line))[0]

const new_record = (f, source) => ({
    ...f, prs: [...new Set(f.prs)], sources: [source], duplicates: 0, status: 'pending',
    predates: false, votes: [], annotations: [],
})

function absorb(dup, f, source) {
    dup.duplicates += 1
    dup.sources.push(source)
    for (const n of f.prs) if (!dup.prs.includes(n)) dup.prs.push(n)
    dup.evidence += '\n[also reported by ' + source + ': ' + f.claim + '] ' + f.evidence
    if (!dup.issue && f.issue) {
        dup.issue = f.issue
        dup.annotations.push('#' + f.issue + ' adopted from ' + source)
    }
}

// Join a reviewer's findings to the records; returns the number of new ones.
function dedup(findings, source) {
    let fresh = 0
    for (const f of findings) {
        f.file = normalize(f.file)
        if (f.issue && !open_issue_numbers.has(f.issue)) {
            log(source + ': ' + f.file + ':' + f.line + ' names #' + f.issue + ', not open')
            f.issue = 0
        }
        if (f.ledger === true) {
            const same = nearest(ledgered, f, source)
            if (same) absorb(same, f, source)
            else {
                const record = new_record(f, source)
                record.status = 'ledgered'
                seen.push(record)
                ledgered.push(record)
            }
            continue
        }
        const dup = nearest(seen.filter((s) => s.status !== 'ledgered'), f, source)
        if (dup) {
            absorb(dup, f, source)
            continue
        }
        const record = new_record(f, source)
        seen.push(record)
        fresh += 1
    }
    return fresh
}

const review_items = [
    ...shards.map((s) => ({ kind: 'shard', label: s.label, shard: s })),
    ...lenses.map((l) => ({ kind: 'lens', label: 'lens:' + l.name, lens: l })),
]

// The findings join in the order of the items, not of completion, so the same
// results give the same records on resume.
const reviewed = await parallel(
    review_items.map((item) => () =>
        run(item.kind === 'shard' ? shard_prompt(item.shard) : lens_prompt(item.lens), {
            agentType: REVIEWER, label: item.label, phase: 'Review', schema: FINDINGS_SCHEMA,
        })),
)
review_items.forEach((item, i) => {
    const result = reviewed[i]
    if (!result) {
        failed_review.push(item.label)
        log(item.label + ': no result (agent failed or was stopped)')
        return
    }
    const fresh = dedup(result.findings, item.label)
    log(item.label + ': ' + result.findings.length + ' findings, ' + fresh + ' new')
})

// ─── Phase: Verify ───

phase('Verify')

// A defect an open Issue names cannot block and takes no refuters. Every other
// one is put to two: a pair of its own while the runtime's limit leaves room
// for a pair per defect, else the defects are spread evenly over the pairs it
// leaves room for, in file order, so that a group is as small as it can be.
const all = seen.filter((f) => f.status !== 'ledgered')
for (const f of all) if (f.issue) f.status = 'known'
const blockable = all
    .filter((f) => !f.issue)
    .sort((x, y) => (x.file < y.file ? -1 : x.file > y.file ? 1 : x.line - y.line))
const group_count = Math.min(blockable.length, refuter_pairs)
const group_size = group_count ? Math.ceil(blockable.length / group_count) : 0
const cut_at = (i) => Math.floor((i * blockable.length) / group_count)
const groups = Array.from({ length: group_count }, (_, i) =>
    blockable.slice(cut_at(i), cut_at(i + 1)))
const verify_agents = groups.length * VERIFY_LENSES.length
log(
    'Verify: ' + blockable.length + ' defects that can block, ' + verify_agents + ' refuters' +
        (group_size > 1 ? ', in groups of up to ' + group_size : ''),
)

// One lens's votes on a group: one per defect, null where none came back.
async function votes_of(group, lens) {
    // The 1-based record index keeps the label unique when two records share a
    // location.
    const label_of = (f) =>
        'verify:' + lens + ':' + f.file + ':' + f.line + '#' + (seen.indexOf(f) + 1)
    const label = label_of(group[0]) + (group.length > 1 ? '+' + (group.length - 1) : '')
    const out = await run(verify_prompt(group, lens), {
        agentType: INVESTIGATOR, label, phase: 'Verify', schema: VERDICTS_SCHEMA,
    }).catch(() => null)
    return group.map((f, i) => {
        const found = out && out.verdicts.find((v) => v.defect === i + 1)
        if (!found) {
            failed_other.push(label_of(f))
            log(label_of(f) + ': no verdict (agent failed, was stopped, or left it out)')
            return null
        }
        const { defect, ...vote } = found
        return { ...vote, lens }
    })
}

await parallel(groups.map((group) => async () => {
    const by_lens = await Promise.all(VERIFY_LENSES.map((lens) => votes_of(group, lens)))
    group.forEach((f, i) => {
        const valid = by_lens.map((votes) => votes[i]).filter(Boolean)
        const refutes = valid.filter((v) => v.refuted).length
        const all_refute = refutes === valid.length && valid.length >= VERIFY_LENSES.length
        if (valid.length === 0) f.status = 'unverified'
        else if (all_refute) f.status = 'dropped'
        else if (refutes > 0) f.status = 'contested'
        else f.status = 'confirmed'
        f.predates = valid.some((v) => v.lens === 'reality' && !v.refuted && v.predates)
        f.votes = valid
    })
}))

const dropped = all.filter((f) => f.status === 'dropped')
// Only a confirmed defect that no open Issue names and that does not predate
// the range blocks the release; it is recommended for a fix before the tag.
// A defect an open Issue names, and a confirmed one that predates the range,
// is a known issue by default. A contested or unverified finding goes to the
// maintainer with the list, undecided.
const findings = all.filter((f) => f.status === 'confirmed' && !f.predates)
const predating = all.filter((f) => f.status === 'confirmed' && f.predates)
const known = all.filter((f) => f.status === 'known')
const undecided = all.filter((f) => f.status === 'contested' || f.status === 'unverified')
for (const f of findings) f.recommendation = 'fix'
for (const f of [...predating, ...known]) f.recommendation = 'known issue'
for (const f of undecided) f.recommendation = 'maintainer to decide'
const recorded = [...known, ...predating]
for (const f of recorded) f.disposition = 'known issue'

log(
    'Review done: ' + all.length + ' defects; ' + findings.length + ' blocking, ' +
        predating.length + ' predating the range, ' + known.length + ' named by an open ' +
        'Issue, ' + undecided.length + ' contested or unverified, ' + dropped.length +
        ' dropped, ' + ledgered.length + ' in the ledger' +
        (failed_review.length ? '; failed reviewers: ' + failed_review.join(', ') : ''),
)

// ─── Phase: Audit ───

phase('Audit')

const candidates = []
for (const f of recorded) {
    if (f.issue && !candidates.some((e) => e.number === f.issue)) {
        candidates.push({ number: f.issue, summary: f.claim })
    }
}
const audit = await run_audit(candidates)
const outcome = audit_outcome(audit)
const audit_verdict = outcome.verdict

// ─── Verdicts (computed here, not by an agent) ───

// A failed reviewer leaves part of the composition unreviewed, which blocks in
// itself, as does a blocking defect or a failed audit.
const verdict =
    failed_review.length > 0 || findings.length > 0 || outcome.failed
        ? 'RELEASE BLOCKED'
        : 'RELEASE READY'

const notes_lines = [...outcome.notes]
if (failed_review.length) {
    notes_lines.push('Incomplete run: ' + failed_review.join(', ') +
        ' returned no result; treated as blocking.')
}
const failed_verifiers = failed_other.filter((l) => l.startsWith('verify:'))
if (failed_verifiers.length) {
    notes_lines.push('Incomplete verification: ' + failed_verifiers.join(', ') + ' returned no ' +
        'result; the affected defects were judged on the remaining votes, or marked unverified.')
}

// The known issues of the release are the audit's list, which takes in the
// candidates above when their defect is still present, plus this run's own
// Issue-named defects; one entry per Issue.
const known_issues = []
for (const k of (audit && audit.known_issues) || []) {
    if (!known_issues.some((e) => e.number === k.number)) known_issues.push(k)
}
for (const f of recorded) {
    if (f.issue && !known_issues.some((e) => e.number === f.issue)) {
        known_issues.push({ number: f.issue, title: issue_title(f.issue), summary: f.claim })
    }
}

// `failed` is read again after Synthesize, which can add to it.
const stats = {
    mode: MODE,
    version: VERSION,
    from: FROM,
    from_sha: scope.from_sha,
    head: scope.head,
    bumped,
    units: scope.units.length,
    range_files: scope.range_files.length,
    multi_pr_files: multi.length,
    shards: shards.length,
    lenses: lenses.map((l) => l.name),
    blocking: findings.length,
    predating: predating.length,
    known: known.length,
    undecided: undecided.length,
    dropped: dropped.length,
    ledgered: ledgered.length,
    max_agents: MAX_AGENTS,
    verify_agents,
    max_defects_per_refuter: group_size,
    get failed() {
        return [...failed_review, ...failed_other]
    },
}

// ─── Phase: Synthesize ───

phase('Synthesize')

const RENDER_EVIDENCE_CHARS = 400
const RENDER_VOTE_CHARS = 240
const clip = (s, n) => (s.length > n ? s.slice(0, n) + '…' : s)
function for_render(f) {
    const { annotations, ...rest } = f
    return {
        ...rest,
        evidence: clip(f.evidence, RENDER_EVIDENCE_CHARS) +
            annotations.map((a) => '\n[' + a + ']').join(''),
        // The report renders the votes of an undecided defect alone.
        votes: undecided.includes(f)
            ? f.votes.map((v) => ({ ...v, evidence: clip(v.evidence, RENDER_VOTE_CHARS) }))
            : [],
    }
}

const SYNTH_PROMPT = [
    'Render the release review report for ' + TAG + ' (head ' + scope.head + ') as Markdown.',
    '',
    'Rules: every finding appears exactly once, with its status tag and its recommendation; do ' +
        'not drop, add, merge, re-rank, or soften one. Order the entries under a heading by ' +
        'file, then line. Each entry: `file:line` [status] claim, and the PRs it names. ' +
        'Authority: the cited authority. Rationale: one sentence from the evidence. Fix: the ' +
        'proposed fix. Recommendation: its recommendation. Every bracketed note at the end of ' +
        'a finding\'s evidence is rendered verbatim as its own line. For contested and ' +
        'unverified entries add one line per verifier vote with its lens, refuted flag, ' +
        'confidence, and evidence. Dropped and ledgered findings take one line each. The audit ' +
        'section lists each audit section with its verdict and items, then the known issues.',
    '',
    'Headings, in this order: `# Release review: ' + TAG + '`, `## For the maintainer: fix ' +
        'before the tag` (the blocking defects), `## Predating the range` (confirmed defects ' +
        'already present at ' + FROM + '; known issues by default), `## Named by an open ' +
        'Issue` (known issues; each names its Issue), `## Contested or unverified`, `## ' +
        'Dropped by verification`, `## Ledger (not re-raised)`, `## Audit`. Write `(none)` ' +
        'under an empty heading. Do not write verdict lines; the workflow appends them.',
    '',
    'Blocking (JSON):',
    JSON.stringify(findings.map(for_render), null, 1),
    '',
    'Predating (JSON):',
    JSON.stringify(predating.map(for_render), null, 1),
    '',
    'Named by an open Issue (JSON):',
    JSON.stringify(known.map(for_render), null, 1),
    '',
    'Contested or unverified (JSON):',
    JSON.stringify(undecided.map(for_render), null, 1),
    '',
    'Dropped (JSON):',
    JSON.stringify(dropped.map(for_render), null, 1),
    '',
    'Ledgered (JSON):',
    JSON.stringify(ledgered.map(for_render), null, 1),
    '',
    'Audit (JSON):',
    JSON.stringify(audit, null, 1),
    '',
    'Stats (JSON):',
    JSON.stringify(stats),
    '',
    'Structured output only.',
].join('\n')

const NOTES_PROMPT = [
    'Draft `docs/releases/' + TAG + '.md`, the release notes for tag ' + TAG + ', per ' +
        'docs/releases/README.md § Source of Truth.',
    'Copy the structure of docs/releases/TEMPLATE.md exactly: every `##` heading as a whole ' +
        'line, in its order, and nothing above the summary line (no `# Title`, no `## ' +
        'Summarized By`); follow each section\'s instructions in the template. Read ' +
        'docs/releases/' + FROM + '.md, when it exists, for tone and length.',
    'Sources: the PRs of the range (`gh pr view <N> --json title,body`), the Issues closed in ' +
        'milestone ' + TAG + ' (`gh issue list --milestone ' + TAG + ' --state closed --limit ' +
        '500 --json number,title,labels`), and the range diff `git diff ' + scope.from_sha +
        ' ' + scope.head + '` for the ABI and protocol version constants ' +
        '(docs/conventions.md § ABI / wire-protocol versions names where they live; list each ' +
        'whose value changed, with its new value). Known Issues lists exactly the entries ' +
        'below, each linking its Issue, or `None` when there are none; the release PR adds ' +
        'the defects the maintainer decides to ship.',
    '',
    'PRs of the range:',
    bullets(scope.units, unit_line),
    '',
    'Known issues (JSON):',
    JSON.stringify(known_issues, null, 1),
    '',
    'Return the whole file as `notes`. Structured output only.',
].join('\n')

const [synthesized, drafted] = await parallel([
    () => run(SYNTH_PROMPT, {
        agentType: INVESTIGATOR, label: 'synthesize', phase: 'Synthesize', schema: REPORT_SCHEMA,
    }),
    () => run(NOTES_PROMPT, {
        agentType: INVESTIGATOR, label: 'notes', phase: 'Synthesize', schema: NOTES_SCHEMA,
    }),
])

if (!synthesized) {
    failed_other.push('synthesize')
    notes_lines.push('The synthesizer returned no result; the report body is a placeholder.')
}
if (!drafted) {
    failed_other.push('notes')
    notes_lines.push('The notes agent returned no result; no release-notes draft was produced.')
}

const body = synthesized
    ? synthesized.report
    : '# Release review: ' + TAG + '\n\nSynthesis agent returned no result; the raw findings ' +
        'are in the `findings`, `predating`, `recorded`, `undecided`, `ledgered`, `dropped`, ' +
        'and `audit` fields.\n'

notes_lines.push('Agents used: ' + agent_calls + ', of which ' + verify_agents +
    ' refuters of the ' + blockable.length + ' defects that can block' +
    (group_size > 1 ? ', in groups of up to ' + group_size : '') + '.')
log(notes_lines[notes_lines.length - 1])

// The two verdict lines stand alone so they can be surfaced verbatim; notes
// follow on their own lines.
const report =
    body.replace(/\s+$/, '') + '\n\n' + verdict + '\n' + audit_verdict + '\n' +
    (notes_lines.length ? '\n' + notes_lines.join('\n') + '\n' : '')

stats.agents = agent_calls

return {
    verdict,
    audit_verdict,
    report,
    notes: drafted ? drafted.notes : null,
    findings: findings,
    predating: predating,
    recorded: recorded,
    undecided: undecided,
    ledgered: ledgered,
    dropped: dropped,
    audit,
    known_issues,
    plan,
    stats: { ...stats },
}
