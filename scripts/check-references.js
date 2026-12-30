'use strict';

// Offline check of the historical acquisition, living register and rendered bibliography.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { execFileSync } = require('node:child_process');
const root = path.resolve(__dirname, '..');
process.chdir(root);
const registerFile = 'docs/references/PROJECT-RELATIONS.json';
const register = JSON.parse(fs.readFileSync(registerFile, 'utf8'));
const bibliographyFile = 'REFERENCIAS.md';
const bibliography = fs.readFileSync(bibliographyFile, 'utf8');
const mirror = 'plugin/smard-agent-flow/method/';
const start = '<!-- project-relations:begin -->';
const end = '<!-- project-relations:end -->';
const self = 'github.com/mardemsean/smaf';
const legacySelf = 'github.com/mardemsean/smard-agent-flow-git';
const known = new Set([self, legacySelf]);
const errors = [];

function check(condition, message) {
  if (!condition) errors.push(message);
}

function repoKey(href) {
  const url = new URL(href);
  let parts = url.pathname.split('/').filter(Boolean);
  if (url.hostname === 'github.com') {
    if (parts.length < 2) return null;
    parts = parts.slice(0, 2);
  } else if (url.hostname === 'gitlab.com') {
    if (parts[0] === 'api') return null;
    const boundary = parts.indexOf('-');
    if (boundary >= 0) parts = parts.slice(0, boundary);
    if (parts.length < 2) return null;
  } else {
    return null;
  }
  return (url.hostname + '/' + parts.join('/')).replace(/\.git$/, '').toLowerCase();
}

function registerUrl(url) {
  const key = repoKey(url);
  if (key) known.add(key);
}

function citation(source) {
  const edition = source.edition_url || (source.inspected_commit
    ? source.url + '/tree/' + source.inspected_commit : source.url);
  const access = new Intl.DateTimeFormat('en-GB', {
    day: 'numeric', month: 'short', year: 'numeric', timeZone: 'UTC'
  }).format(new Date(source.accessed + 'T00:00:00Z'));
  return source.author + '. **' + source.title + '**. ' +
    (source.version ? source.version + '. ' : '') +
    (source.place ? source.place + ', ' : '') + source.year + '. ' +
    (source.medium || 'Software or documentation repository') +
    '. Available at: <' + edition + '>. Accessed on: ' + access + '.';
}

const frozen = fs.readFileSync(register.snapshot.path);
check(crypto.createHash('sha256').update(frozen).digest('hex') === register.snapshot.sha256,
  'Historical snapshot digest differs from the register.');
check(bibliography.includes(register.snapshot.sha256), 'Historical digest differs from the published bibliography.');
const acquisition = JSON.parse(frozen);
check(acquisition.repositories.reduce((count, repo) => count + repo.files, 0) === acquisition.total_source_files,
  'The snapshot file count does not reconcile.');
for (const repo of acquisition.repositories) registerUrl(repo.source_url);

const groups = new Map();
const identifiers = new Set();
for (const source of register.sources) {
  for (const key of ['title', 'author', 'year', 'url', 'group', 'accessed']) {
    check(typeof source[key] === 'string' && source[key].trim(), source.title + ': missing ' + key);
  }
  check(!identifiers.has(source.url), 'Duplicate source: ' + source.url);
  identifiers.add(source.url);
  registerUrl(source.url);
  for (const related of source.related_urls || []) registerUrl(related);
  check(/^\d{4}$/.test(source.year), 'Invalid edition year: ' + source.title);
  check(/^\d{4}-\d{2}-\d{2}$/.test(source.accessed), 'Invalid access date: ' + source.title);
  check(!source.inspected_commit || /^[a-f0-9]{40}$/.test(source.inspected_commit), 'Invalid revision: ' + source.title);
  check(source.relations.length > 0, 'No attributed activity: ' + source.title);
  for (const relation of source.relations) {
    check(/^\d{4}-\d{2}-\d{2}$/.test(relation.recorded_on), 'Missing relation date: ' + source.title);
    check(relation.activity && relation.account && relation.evidence.length, 'Incomplete relation for ' + source.title);
    for (const item of relation.evidence) {
      if (!item.startsWith('https://')) check(fs.existsSync(item) && fs.statSync(item).isFile(), 'Missing evidence: ' + item);
    }
  }
  if (!groups.has(source.group)) groups.set(source.group, []);
  groups.get(source.group).push(source);
}

const sections = [];
for (const [group, sources] of groups) {
  sections.push('### ' + group);
  const ordered = sources.sort((a, b) => (a.author + a.title).localeCompare(b.author + b.title, 'pt-BR'));
  for (const source of ordered) {
    sections.push(citation(source));
    for (const relation of source.relations) {
      sections.push(relation.account);
    }
  }
}
sections.push('### Open questions of attribution and use');
for (const question of register.open_attributions) {
  check(question.name && question.relation, 'Empty open attribution.');
  sections.push('**' + question.name + '.** ' + question.relation);
}
const bounds = [bibliography.indexOf(start), bibliography.indexOf(end)];
check(bounds[0] >= 0 && bounds[1] > bounds[0] &&
  bibliography.lastIndexOf(start) === bounds[0] && bibliography.lastIndexOf(end) === bounds[1],
  'Expected one bounded bibliography.');
const rendered = bibliography.slice(0, bounds[0]) + start + '\n\n' +
  sections.join('\n\n') + '\n\n' + bibliography.slice(bounds[1]);

// The documentary scan checks literal HTTP(S) repository links. Named or private
// sources and material without links require the review described in REFERENCIAS.md.
const names = execFileSync('git', ['ls-files', '-z', '--cached', '--others', '--exclude-standard'],
  { encoding: 'utf8' }).split('\0').filter(Boolean);
for (const name of names) {
  if (name.startsWith(mirror) || name === registerFile || !fs.existsSync(name) || !fs.lstatSync(name).isFile()) continue;
  const bytes = fs.readFileSync(name);
  if (bytes.includes(0)) continue;
  const links = bytes.toString('utf8').matchAll(/https?:\/\/(?:github|gitlab)\.com\/[\w./%-]+/gi);
  for (const match of links) {
    const key = repoKey(match[0].replace(/[.,]+$/, ''));
    if (key && !known.has(key)) errors.push(name + ': unregistered repository ' + key);
  }
}
const write = process.argv[2] === '--write';
if (!write) {
  check(rendered === bibliography, 'Refresh REFERENCIAS.md with --write.');
  for (const file of [registerFile, register.snapshot.path, bibliographyFile]) {
    check(fs.existsSync(mirror + file) && fs.readFileSync(file).equals(fs.readFileSync(mirror + file)),
      'Refresh packaged copy: ' + file);
  }
}
if (errors.length) {
  for (const error of new Set(errors)) console.error(error);
  process.exitCode = 1;
} else {
  if (write && rendered !== bibliography) fs.writeFileSync(bibliographyFile, rendered);
  console.log(acquisition.repositories.length + ' historical snapshots, ' + register.sources.length +
    ' later source records, ' + register.open_attributions.length + ' open questions.');
}
