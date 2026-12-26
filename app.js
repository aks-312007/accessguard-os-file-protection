/* ==========================================================
   AccessGuard OS — File Protection & Access Control Engine
   OSPP Lab ESA | Akshay Kanhayya Kulkarni (SRN: 02FE26BCS422)
   ========================================================== */

const STORAGE_KEY = 'accessguard_os_state_v1';

const PERM_INFO = {
  r: { label: 'READ', name: 'Read', bit: 4, verb: 'open and view', color: 'r' },
  w: { label: 'WRITE', name: 'Write', bit: 2, verb: 'edit and save', color: 'w' },
  x: { label: 'EXECUTE', name: 'Execute', bit: 1, verb: 'run as a program', color: 'x' }
};

const DEFAULT_USERS = [
  { name: 'root', group: 'admin', groups: ['admin'], role: 'superuser', builtIn: true },
  { name: 'akshay', group: 'devs', groups: ['devs', 'students'], role: 'standard', builtIn: true },
  { name: 'priya', group: 'devs', groups: ['devs'], role: 'standard', builtIn: true },
  { name: 'rohan', group: 'students', groups: ['students'], role: 'standard', builtIn: true },
  { name: 'guest', group: 'guests', groups: ['guests'], role: 'standard', builtIn: true }
];

const DEFAULT_FILES = [
  {
    name: 'os_lab.c',
    owner: 'akshay',
    group: 'devs',
    perms: { owner: 'rwx', group: 'r-x', others: 'r--' },
    acl: [{ user: 'guest', effect: 'deny', perm: 'w' }]
  },
  {
    name: 'marks.xlsx',
    owner: 'root',
    group: 'admin',
    perms: { owner: 'rw-', group: 'r--', others: '---' },
    acl: [{ user: 'akshay', effect: 'allow', perm: 'r' }]
  },
  {
    name: 'notes.txt',
    owner: 'akshay',
    group: 'students',
    perms: { owner: 'rw-', group: 'rw-', others: 'r--' },
    acl: []
  },
  {
    name: 'deploy.sh',
    owner: 'priya',
    group: 'devs',
    perms: { owner: 'rwx', group: 'r-x', others: '---' },
    acl: []
  },
  {
    name: 'secret.key',
    owner: 'root',
    group: 'admin',
    perms: { owner: 'rw-', group: '---', others: '---' },
    acl: []
  },
  {
    name: 'readme.md',
    owner: 'priya',
    group: 'students',
    perms: { owner: 'r--', group: 'r--', others: 'r--' },
    acl: []
  }
];

const PRESETS = [
  {
    id: 'owner-read',
    label: 'Owner reads own file',
    type: 'allow',
    user: 'akshay',
    file: 'os_lab.c',
    perm: 'r',
    model: 'posix'
  },
  {
    id: 'guest-write',
    label: 'Guest tries to write',
    type: 'deny',
    user: 'guest',
    file: 'notes.txt',
    perm: 'w',
    model: 'posix'
  },
  {
    id: 'group-exec',
    label: 'Dev executes script',
    type: 'allow',
    user: 'akshay',
    file: 'deploy.sh',
    perm: 'x',
    model: 'posix'
  },
  {
    id: 'acl-override',
    label: 'ACL allows student read',
    type: 'special',
    user: 'akshay',
    file: 'marks.xlsx',
    perm: 'r',
    model: 'acl'
  },
  {
    id: 'no-exec',
    label: 'Run non-executable file',
    type: 'deny',
    user: 'rohan',
    file: 'readme.md',
    perm: 'x',
    model: 'posix'
  },
  {
    id: 'root-bypass',
    label: 'Root overrides check',
    type: 'special',
    user: 'root',
    file: 'secret.key',
    perm: 'w',
    model: 'posix'
  },
  {
    id: 'missing-user',
    label: 'Unknown user attempt',
    type: 'deny',
    user: 'unknown_user',
    file: 'secret.key',
    perm: 'r',
    model: 'posix'
  }
];

/* ------------------ State ------------------ */
let state = {
  users: [],
  files: [],
  logs: [],
  selectedPerm: 'r',
  selectedModel: 'posix',
  speed: 1,
  logFilter: 'all',
  newlyAddedFile: null
};

// Active simulation runner state
let sim = {
  timerIds: [],
  isRunning: false,
  plan: null,
  currentStepIdx: -1,
  manualMode: false
};

let presetCursor = 0;

/* ------------------ DOM Refs ------------------ */
const el = {};

function cacheElements() {
  el.presetsList = document.getElementById('presets-list');
  el.accessForm = document.getElementById('access-form');
  el.inputUser = document.getElementById('input-user');
  el.inputFile = document.getElementById('input-file');
  el.usersDatalist = document.getElementById('users-datalist');
  el.filesDatalist = document.getElementById('files-datalist');
  el.selectedUserMeta = document.getElementById('selected-user-meta');
  el.selectedFileMeta = document.getElementById('selected-file-meta');
  el.userQuickChips = document.getElementById('user-quick-chips');
  el.fileQuickChips = document.getElementById('file-quick-chips');
  el.modelHint = document.getElementById('model-hint');
  el.btnRunCheck = document.getElementById('btn-run-check');
  el.btnStepMode = document.getElementById('btn-step-mode');
  el.btnRandomInput = document.getElementById('btn-random-input');
  el.btnTryNext = document.getElementById('btn-try-next');
  el.btnReplay = document.getElementById('btn-replay');
  el.btnHeaderReset = document.getElementById('btn-header-reset');
  el.btnHeaderGuide = document.getElementById('btn-header-guide');
  el.btnClearLog = document.getElementById('btn-clear-log');

  // Add user / file forms
  el.addUserForm = document.getElementById('add-user-form');
  el.newUserName = document.getElementById('new-user-name');
  el.newUserGroup = document.getElementById('new-user-group');
  el.newUserRole = document.getElementById('new-user-role');

  el.addFileForm = document.getElementById('add-file-form');
  el.newFileName = document.getElementById('new-file-name');
  el.newFileOwner = document.getElementById('new-file-owner');
  el.newFileGroup = document.getElementById('new-file-group');
  el.newFileModePreview = document.getElementById('new-file-mode-preview');
  el.newFileAclUser = document.getElementById('new-file-acl-user');
  el.newFileAclEffect = document.getElementById('new-file-acl-effect');
  el.newFileAclPerm = document.getElementById('new-file-acl-perm');

  // Visualization stage
  el.stageSubtitle = document.getElementById('stage-subtitle');
  el.stageStatusPill = document.getElementById('stage-status-pill');
  el.stageStatusText = document.getElementById('stage-status-text');
  el.hwUser = document.getElementById('hw-user');
  el.hwFile = document.getElementById('hw-file');
  el.highwayFill = document.getElementById('highway-fill');
  el.requestPacket = document.getElementById('request-packet');
  el.packetBadge = document.getElementById('packet-badge');
  el.packetLabel = document.getElementById('packet-label');
  el.pipelineSteps = document.getElementById('pipeline-steps');

  // Bit comparator
  el.comparatorDesc = document.getElementById('comparator-desc');
  el.cmpSymbolic = document.getElementById('cmp-symbolic');
  el.cmpOctal = document.getElementById('cmp-octal');
  el.bitSlotsGrid = document.getElementById('bit-slots-grid');
  el.aclStrip = document.getElementById('acl-strip');

  // Verdict
  el.verdictBanner = document.getElementById('verdict-banner');
  el.verdictIconWrap = document.getElementById('verdict-icon-wrap');
  el.verdictKicker = document.getElementById('verdict-kicker');
  el.verdictTitle = document.getElementById('verdict-title');
  el.verdictReason = document.getElementById('verdict-reason');
  el.verdictTip = document.getElementById('verdict-tip');
  el.kernelTrace = document.getElementById('kernel-trace');

  // Explorer tabs
  el.matrixTbody = document.getElementById('matrix-tbody');
  el.usersGrid = document.getElementById('users-grid');
  el.logList = document.getElementById('log-list');
  el.countFiles = document.getElementById('count-files');
  el.countUsers = document.getElementById('count-users');
  el.countLogs = document.getElementById('count-logs');
  el.toast = document.getElementById('toast');
}

/* ------------------ Utilities ------------------ */
function clone(obj) {
  return JSON.parse(JSON.stringify(obj));
}

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function tripletToOctal(t) {
  return (t[0] === 'r' ? 4 : 0) + (t[1] === 'w' ? 2 : 0) + (t[2] === 'x' ? 1 : 0);
}

function permsToSymbolic(perms) {
  return `${perms.owner}${perms.group}${perms.others}`;
}

function permsToOctal(perms) {
  return `${tripletToOctal(perms.owner)}${tripletToOctal(perms.group)}${tripletToOctal(perms.others)}`;
}

function hasBit(triplet, bit) {
  const idx = bit === 'r' ? 0 : bit === 'w' ? 1 : 2;
  return triplet[idx] === bit;
}

function toggleBit(triplet, bit) {
  const chars = triplet.split('');
  const idx = bit === 'r' ? 0 : bit === 'w' ? 1 : 2;
  chars[idx] = chars[idx] === bit ? '-' : bit;
  return chars.join('');
}

function getInitials(name) {
  return name.slice(0, 2).toUpperCase();
}

function showToast(msg, type = 'default') {
  el.toast.textContent = msg;
  el.toast.className = `toast show ${type === 'error' ? 'toast-error' : type === 'success' ? 'toast-success' : ''}`;
  clearTimeout(showToast._t);
  showToast._t = setTimeout(() => {
    el.toast.classList.remove('show');
  }, 2600);
}

function saveState() {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify({
      users: state.users,
      files: state.files,
      logs: state.logs
    }));
  } catch (_) {
    // Ignore storage errors (private mode, etc.)
  }
}

function loadState() {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (raw) {
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed.users) && parsed.users.length && Array.isArray(parsed.files) && parsed.files.length) {
        state.users = parsed.users;
        state.files = parsed.files;
        state.logs = Array.isArray(parsed.logs) ? parsed.logs : [];
        return;
      }
    }
  } catch (_) {
    // Fallback to defaults
  }
  state.users = clone(DEFAULT_USERS);
  state.files = clone(DEFAULT_FILES);
  state.logs = [];
}

function findUser(name) {
  const clean = name.trim().toLowerCase();
  return state.users.find(u => u.name.toLowerCase() === clean) || null;
}

function findFile(name) {
  const clean = name.trim().toLowerCase();
  return state.files.find(f => f.name.toLowerCase() === clean) || null;
}

function formatNow() {
  const d = new Date();
  return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

/* ------------------ Access Control Evaluation Engine ------------------ */
function buildSimulationPlan(userNameRaw, fileNameRaw, perm, model) {
  const userName = userNameRaw.trim();
  const fileName = fileNameRaw.trim();
  const pInfo = PERM_INFO[perm];
  const userObj = findUser(userName);
  const fileObj = findFile(fileName);

  const steps = [];
  let allowed = false;
  let matchedScope = null; // 'owner' | 'group' | 'others' | 'root' | 'acl'
  let aclMatch = null;
  let finalReason = '';
  let tip = '';
  let shortRule = '';

  // Step 1: Request Received
  steps.push({
    key: 'request',
    num: 1,
    title: 'Request Received',
    outcome: 'pass',
    packetPct: 14,
    detail: `Process asks OS to ${pInfo.verb} (${pInfo.label}) "${fileName}" on behalf of "${userName}".`,
    tags: [`USER=${userName}`, `PERM=${perm.toUpperCase()}`, `MODE=${model.toUpperCase()}`],
    trace: `[STEP 1] syscall open/exec("${fileName}", ${pInfo.label}) by "${userName}" [${model.toUpperCase()}]`,
    traceType: 'step'
  });

  // Step 2: User Lookup
  if (!userObj) {
    finalReason = `User "${userName}" does not exist in the system user table (/etc/passwd). Unknown users cannot access any file.`;
    tip = `Fix: Add "${userName}" using the "+ Add User" form on the left, or pick an existing user.`;
    shortRule = 'Unknown User';

    steps.push({
      key: 'user',
      num: 2,
      title: 'User Lookup',
      outcome: 'fail',
      packetPct: 30,
      detail: `User "${userName}" was NOT found in system accounts. Authentication failed.`,
      tags: ['NOT FOUND', 'ERROR'],
      trace: `[STEP 2] lookup /etc/passwd -> "${userName}" NOT FOUND. Aborting check.`,
      traceType: 'deny'
    });
    steps.push({
      key: 'file', num: 3, title: 'File Lookup', outcome: 'skip', packetPct: 30,
      detail: 'Skipped because user lookup already failed.', tags: ['SKIPPED'],
      trace: `[STEP 3] skipped (authentication failed)`
    });
    steps.push({
      key: 'identity', num: 4, title: 'Identity Match', outcome: 'skip', packetPct: 30,
      detail: 'Skipped because no valid user profile exists.', tags: ['SKIPPED'],
      trace: `[STEP 4] skipped`
    });
    steps.push({
      key: 'permission', num: 5, title: 'Permission Check', outcome: 'skip', packetPct: 30,
      detail: 'Skipped — permission bits are not evaluated.', tags: ['SKIPPED'],
      trace: `[STEP 5] skipped`
    });
    steps.push({
      key: 'decision', num: 6, title: 'Final Decision', outcome: 'fail', packetPct: 30,
      detail: `ACCESS DENIED — unknown user "${userName}".`, tags: ['DENIED'],
      trace: `[DECISION] ACCESS DENIED (reason: user not found)`,
      traceType: 'deny'
    });

    return { userName, fileName, perm, model, userObj, fileObj, allowed: false, matchedScope, aclMatch, steps, finalReason, tip, shortRule };
  }

  steps.push({
    key: 'user',
    num: 2,
    title: 'User Lookup',
    outcome: 'pass',
    packetPct: 32,
    detail: `Found "${userObj.name}" (${userObj.role === 'superuser' ? 'Superuser / UID 0' : 'Standard User'}). Groups: ${userObj.groups.join(', ')}.`,
    tags: [userObj.role === 'superuser' ? 'UID=0 ROOT' : 'VALID USER', `GRP=${userObj.groups.join(',')}`],
    trace: `[STEP 2] lookup /etc/passwd -> FOUND "${userObj.name}" role=${userObj.role} groups=[${userObj.groups.join(', ')}]`,
    traceType: 'info'
  });

  // Step 3: File & Inode Lookup
  if (!fileObj) {
    finalReason = `File "${fileName}" was not found in the file system. The OS cannot check permissions for a file that does not exist.`;
    tip = `Fix: Create "${fileName}" using the "+ Add File" tab on the left, or select a file from the list.`;
    shortRule = 'File Not Found';

    steps.push({
      key: 'file',
      num: 3,
      title: 'File & Inode Lookup',
      outcome: 'fail',
      packetPct: 48,
      detail: `File "${fileName}" does not exist in the directory table.`,
      tags: ['ENOENT', 'NOT FOUND'],
      trace: `[STEP 3] stat("${fileName}") -> ENOENT (file not found). Aborting.`,
      traceType: 'deny'
    });
    steps.push({
      key: 'identity', num: 4, title: 'Identity Match', outcome: 'skip', packetPct: 48,
      detail: 'Skipped because file metadata does not exist.', tags: ['SKIPPED'], trace: `[STEP 4] skipped`
    });
    steps.push({
      key: 'permission', num: 5, title: 'Permission Check', outcome: 'skip', packetPct: 48,
      detail: 'Skipped — no inode permission bits to inspect.', tags: ['SKIPPED'], trace: `[STEP 5] skipped`
    });
    steps.push({
      key: 'decision', num: 6, title: 'Final Decision', outcome: 'fail', packetPct: 48,
      detail: `ACCESS DENIED — file "${fileName}" not found.`, tags: ['DENIED'],
      trace: `[DECISION] ACCESS DENIED (reason: file not found)`,
      traceType: 'deny'
    });

    return { userName, fileName, perm, model, userObj, fileObj, allowed: false, matchedScope, aclMatch, steps, finalReason, tip, shortRule };
  }

  const symbolic = permsToSymbolic(fileObj.perms);
  const octal = permsToOctal(fileObj.perms);
  steps.push({
    key: 'file',
    num: 3,
    title: 'File & Inode Lookup',
    outcome: 'pass',
    packetPct: 52,
    detail: `Loaded inode for "${fileObj.name}". Owner: ${fileObj.owner}, Group: ${fileObj.group}, Mode: ${symbolic} (${octal}).`,
    tags: [`${symbolic}`, `chmod ${octal}`],
    trace: `[STEP 3] inode("${fileObj.name}") owner=${fileObj.owner} group=${fileObj.group} mode=${symbolic} (${octal})`,
    traceType: 'info'
  });

  // Check ACL first if ACL mode is enabled
  if (model === 'acl' && Array.isArray(fileObj.acl) && fileObj.acl.length > 0) {
    const entry = fileObj.acl.find(
      a => a.user.toLowerCase() === userObj.name.toLowerCase() && a.perm.includes(perm)
    );
    if (entry) {
      aclMatch = entry;
      matchedScope = 'acl';
      allowed = entry.effect === 'allow';
      shortRule = `ACL ${entry.effect.toUpperCase()}`;

      steps.push({
        key: 'identity',
        num: 4,
        title: 'Identity Match (ACL)',
        outcome: 'pass',
        packetPct: 70,
        detail: `Explicit ACL rule found for user "${userObj.name}" (${entry.effect.toUpperCase()} ${entry.perm.toUpperCase()}). ACL overrides standard POSIX bits.`,
        tags: ['ACL MATCH', `${entry.effect.toUpperCase()}:${entry.perm.toUpperCase()}`],
        trace: `[STEP 4] ACL check -> MATCH user:${userObj.name}:${entry.effect}:${entry.perm} (overrides POSIX)`,
        traceType: 'warn'
      });

      steps.push({
        key: 'permission',
        num: 5,
        title: 'Permission Check',
        outcome: allowed ? 'pass' : 'fail',
        packetPct: 86,
        detail: allowed
          ? `ACL explicitly ALLOWS "${userObj.name}" to ${pInfo.verb} "${fileObj.name}".`
          : `ACL explicitly DENIES "${userObj.name}" from trying to ${pInfo.verb} "${fileObj.name}".`,
        tags: [`NEED ${perm.toUpperCase()}`, allowed ? 'ACL ALLOW' : 'ACL DENY'],
        trace: `[STEP 5] evaluate ACL rule -> ${allowed ? 'PERMITTED' : 'BLOCKED'} for ${pInfo.label}`,
        traceType: allowed ? 'allow' : 'deny'
      });

      finalReason = allowed
        ? `In ACL + POSIX mode, "${fileObj.name}" has an explicit ACL rule ALLOWING "${userObj.name}" to ${pInfo.name} (${perm.toUpperCase()}), overriding the standard POSIX bits (${symbolic}).`
        : `In ACL + POSIX mode, "${fileObj.name}" has an explicit ACL rule DENYING "${userObj.name}" from ${pInfo.name} (${perm.toUpperCase()}), even if POSIX bits would allow it.`;

      tip = allowed
        ? `Try switching to "POSIX (Owner/Group/Others)" mode to see what happens without the ACL override!`
        : `Tip: Remove the ACL deny entry or switch to POSIX mode to compare results.`;

      steps.push({
        key: 'decision',
        num: 6,
        title: 'Final Decision',
        outcome: allowed ? 'pass' : 'fail',
        packetPct: 100,
        detail: allowed ? `ACCESS GRANTED via ACL rule.` : `ACCESS DENIED via ACL rule.`,
        tags: [allowed ? 'GRANTED' : 'DENIED', 'ACL'],
        trace: `[DECISION] ${allowed ? 'ACCESS GRANTED' : 'ACCESS DENIED'} (ACL rule for ${userObj.name})`,
        traceType: allowed ? 'allow' : 'deny'
      });

      return { userName: userObj.name, fileName: fileObj.name, perm, model, userObj, fileObj, allowed, matchedScope, aclMatch, steps, finalReason, tip, shortRule };
    }
  }

  // Superuser check
  if (userObj.role === 'superuser') {
    matchedScope = 'root';
    allowed = true;
    shortRule = 'Superuser (root)';

    steps.push({
      key: 'identity',
      num: 4,
      title: 'Identity Match',
      outcome: 'pass',
      packetPct: 70,
      detail: `User "${userObj.name}" is a Superuser (UID 0 / root). Root has administrative bypass over standard file bits.`,
      tags: ['ROOT BYPASS', 'UID 0'],
      trace: `[STEP 4] privilege check -> "${userObj.name}" is SUPERUSER (UID 0). Bypassing discretionary bits.`,
      traceType: 'warn'
    });

    steps.push({
      key: 'permission',
      num: 5,
      title: 'Permission Check',
      outcome: 'pass',
      packetPct: 86,
      detail: `Superuser automatically receives ${pInfo.label} (${perm.toUpperCase()}) access, even though POSIX bits are ${symbolic}.`,
      tags: ['BYPASSED', `NEED ${perm.toUpperCase()}`],
      trace: `[STEP 5] root privilege override -> ${pInfo.label} GRANTED (POSIX ${symbolic} bypassed)`,
      traceType: 'allow'
    });

    finalReason = `"${userObj.name}" is a superuser (root, UID 0). Operating systems let administrators bypass standard Owner/Group/Others restrictions so they can manage and recover system files.`;
    tip = `Security tip (Least Privilege): Normal daily work should use a standard user like "akshay", not "root"!`;

    steps.push({
      key: 'decision',
      num: 6,
      title: 'Final Decision',
      outcome: 'pass',
      packetPct: 100,
      detail: `ACCESS GRANTED by root privilege override.`,
      tags: ['GRANTED', 'SUPERUSER'],
      trace: `[DECISION] ACCESS GRANTED (root superuser override)`,
      traceType: 'allow'
    });

    return { userName: userObj.name, fileName: fileObj.name, perm, model, userObj, fileObj, allowed: true, matchedScope, aclMatch, steps, finalReason, tip, shortRule };
  }

  // Standard POSIX Owner -> Group -> Others match
  let scopeLabel = '';
  let triplet = '';
  if (userObj.name.toLowerCase() === fileObj.owner.toLowerCase()) {
    matchedScope = 'owner';
    scopeLabel = 'Owner (u)';
    triplet = fileObj.perms.owner;
  } else if (userObj.groups.map(g => g.toLowerCase()).includes(fileObj.group.toLowerCase())) {
    matchedScope = 'group';
    scopeLabel = `Group (g: ${fileObj.group})`;
    triplet = fileObj.perms.group;
  } else {
    matchedScope = 'others';
    scopeLabel = 'Others (o)';
    triplet = fileObj.perms.others;
  }

  const noAclNote = model === 'acl' ? ' No matching ACL entry found, falling back to POSIX.' : '';
  steps.push({
    key: 'identity',
    num: 4,
    title: 'Identity Match',
    outcome: 'pass',
    packetPct: 70,
    detail: `Matched ${scopeLabel} triplet [${triplet}].${noAclNote}`,
    tags: [matchedScope.toUpperCase(), `BITS=${triplet}`],
    trace: `[STEP 4]${noAclNote} match identity -> ${scopeLabel} (triplet: ${triplet})`,
    traceType: 'step'
  });

  // Step 5: Test requested bit
  allowed = hasBit(triplet, perm);
  shortRule = `${matchedScope.toUpperCase()} (${triplet})`;

  steps.push({
    key: 'permission',
    num: 5,
    title: 'Permission Check',
    outcome: allowed ? 'pass' : 'fail',
    packetPct: 86,
    detail: allowed
      ? `Checked "${perm.toUpperCase()}" bit in ${scopeLabel} [${triplet}]: bit is ON (${perm})! User can ${pInfo.verb}.`
      : `Checked "${perm.toUpperCase()}" bit in ${scopeLabel} [${triplet}]: bit is OFF (-)! User cannot ${pInfo.verb}.`,
    tags: [`${perm.toUpperCase()} = ${allowed ? '1 (ON)' : '0 (OFF)'}`, `${triplet}`],
    trace: `[STEP 5] check bit '${perm}' in ${matchedScope} "${triplet}" -> ${allowed ? 'SET (1) OK' : 'UNSET (0) FAIL'}`,
    traceType: allowed ? 'allow' : 'deny'
  });

  if (allowed) {
    finalReason = `"${userObj.name}" matched the ${scopeLabel} rules on "${fileObj.name}". The ${pInfo.name} (${perm.toUpperCase()}) bit in [${triplet}] is turned ON, so the OS allows this action.`;
    tip = `Want to see it get denied? Click the "${perm.toUpperCase()}" badge for "${fileObj.name}" in the Protection Matrix below and run the check again!`;
  } else {
    finalReason = `"${userObj.name}" matched the ${scopeLabel} rules on "${fileObj.name}", which only grants [${triplet}]. Because the ${pInfo.name} (${perm.toUpperCase()}) bit is turned OFF (-), the OS blocks access.`;
    tip = `Fix: In the Protection Matrix below, turn ON the "${perm.toUpperCase()}" bit under ${matchedScope.charAt(0).toUpperCase() + matchedScope.slice(1)} for "${fileObj.name}" and re-run the check.`;
  }

  steps.push({
    key: 'decision',
    num: 6,
    title: 'Final Decision',
    outcome: allowed ? 'pass' : 'fail',
    packetPct: 100,
    detail: allowed
      ? `ACCESS GRANTED — ${userObj.name} may ${pInfo.name} ${fileObj.name}.`
      : `ACCESS DENIED — ${pInfo.name} blocked for ${userObj.name}.`,
    tags: [allowed ? 'GRANTED' : 'DENIED', shortRule],
    trace: `[DECISION] ${allowed ? 'ACCESS GRANTED' : 'ACCESS DENIED'} (${matchedScope}: ${triplet}, need ${perm})`,
    traceType: allowed ? 'allow' : 'deny'
  });

  return {
    userName: userObj.name,
    fileName: fileObj.name,
    perm,
    model,
    userObj,
    fileObj,
    allowed,
    matchedScope,
    aclMatch,
    steps,
    finalReason,
    tip,
    shortRule
  };
}

/* ------------------ Rendering ------------------ */
function renderPresets() {
  el.presetsList.innerHTML = PRESETS.map(p => `
    <button type="button" class="preset-btn" data-preset="${p.id}">
      <span class="preset-dot ${p.type}"></span>
      ${escapeHtml(p.label)}
    </button>
  `).join('');
}

function renderInputsMetadata() {
  const userName = el.inputUser.value.trim();
  const fileName = el.inputFile.value.trim();
  const userObj = findUser(userName);
  const fileObj = findFile(fileName);

  // Header preview in packet highway
  el.hwUser.textContent = userName || '—';
  el.hwFile.textContent = fileName || '—';
  el.packetBadge.textContent = PERM_INFO[state.selectedPerm].label;
  el.packetLabel.textContent = `${userName || '?'} → ${fileName || '?'}`;

  if (!userName) {
    el.selectedUserMeta.textContent = 'Select or type';
  } else if (userObj) {
    el.selectedUserMeta.textContent = userObj.role === 'superuser'
      ? 'Superuser (root)'
      : `Group: ${userObj.groups.join(', ')}`;
  } else {
    el.selectedUserMeta.textContent = 'Not in system (will deny)';
  }

  if (!fileName) {
    el.selectedFileMeta.textContent = 'Select or type';
  } else if (fileObj) {
    el.selectedFileMeta.textContent = `${permsToSymbolic(fileObj.perms)} (${permsToOctal(fileObj.perms)})`;
  } else {
    el.selectedFileMeta.textContent = 'Missing file (will deny)';
  }

  // Highlight active chips
  document.querySelectorAll('#user-quick-chips .q-chip').forEach(btn => {
    btn.classList.toggle('active', btn.dataset.val.toLowerCase() === userName.toLowerCase());
  });
  document.querySelectorAll('#file-quick-chips .q-chip').forEach(btn => {
    btn.classList.toggle('active', btn.dataset.val.toLowerCase() === fileName.toLowerCase());
  });

  // Update matrix selected row
  document.querySelectorAll('#matrix-tbody tr').forEach(tr => {
    tr.classList.toggle('row-selected', tr.dataset.file.toLowerCase() === fileName.toLowerCase());
  });

  // Update users grid selection
  document.querySelectorAll('#users-grid .user-card').forEach(card => {
    card.classList.toggle('selected', card.dataset.user.toLowerCase() === userName.toLowerCase());
  });

  // If idle, update bit comparator preview for current file
  if (!sim.isRunning && !sim.plan) {
    renderBitComparator(fileObj, null, null, null);
  }
}

function renderDatalistsAndChips() {
  el.usersDatalist.innerHTML = state.users.map(u => `<option value="${escapeHtml(u.name)}"></option>`).join('');
  el.filesDatalist.innerHTML = state.files.map(f => `<option value="${escapeHtml(f.name)}"></option>`).join('');

  el.userQuickChips.innerHTML = state.users.map(u => `
    <button type="button" class="q-chip" data-pick-user="${escapeHtml(u.name)}" data-val="${escapeHtml(u.name)}">
      ${escapeHtml(u.name)}
    </button>
  `).join('');

  el.fileQuickChips.innerHTML = state.files.map(f => `
    <button type="button" class="q-chip mono" data-pick-file="${escapeHtml(f.name)}" data-val="${escapeHtml(f.name)}">
      ${escapeHtml(f.name)}
    </button>
  `).join('');

  // Populate Add File owner & ACL user selects
  const prevOwner = el.newFileOwner.value;
  el.newFileOwner.innerHTML = state.users.map(u => `<option value="${escapeHtml(u.name)}">${escapeHtml(u.name)}</option>`).join('');
  if (state.users.some(u => u.name === prevOwner)) {
    el.newFileOwner.value = prevOwner;
  } else if (state.users.some(u => u.name === 'akshay')) {
    el.newFileOwner.value = 'akshay';
  }

  el.newFileAclUser.innerHTML = `<option value="">None</option>` +
    state.users.map(u => `<option value="${escapeHtml(u.name)}">${escapeHtml(u.name)}</option>`).join('');

  el.countFiles.textContent = state.files.length;
  el.countUsers.textContent = state.users.length;
  el.countLogs.textContent = state.logs.length;
}

function renderInitialPipeline() {
  const defaults = [
    { num: 1, title: 'Request Received', detail: 'Captures user, file, and requested action (R/W/X).' },
    { num: 2, title: 'User Lookup', detail: 'Checks if the user exists and loads their groups.' },
    { num: 3, title: 'File & Inode Lookup', detail: 'Loads owner, group, and permission bits.' },
    { num: 4, title: 'Identity Match', detail: 'Decides Owner, Group, Others, Root, or ACL rule.' },
    { num: 5, title: 'Permission Check', detail: 'Tests whether the requested bit is ON (1) or OFF (0).' },
    { num: 6, title: 'Final Decision', detail: 'Grants or denies access and logs the event.' }
  ];

  el.pipelineSteps.innerHTML = defaults.map(s => `
    <article class="p-step" data-step-idx="${s.num - 1}">
      <div class="p-step-top">
        <span class="p-step-num">Step ${s.num}</span>
        <span class="p-step-icon">${s.num}</span>
      </div>
      <h3 class="p-step-title">${s.title}</h3>
      <p class="p-step-detail">${s.detail}</p>
      <div class="p-step-meta"></div>
    </article>
  `).join('');
}

function renderBitComparator(fileObj, matchedScope, testPerm, isAllowed) {
  if (!fileObj) {
    el.cmpSymbolic.textContent = '---------';
    el.cmpOctal.textContent = '---';
    el.comparatorDesc.textContent = 'Select an existing file to inspect its Owner, Group, and Others permission bits.';
    el.bitSlotsGrid.innerHTML = ['owner', 'group', 'others'].map(scope => `
      <div class="slot-group">
        <div class="slot-group-header">
          <span class="slot-group-name">${scope}</span>
          <span class="slot-match-tag">Match</span>
        </div>
        <div class="slot-bits">
          ${['R', 'W', 'X'].map(b => `
            <div class="slot-bit is-off"><span class="bit-char">-</span><span class="bit-val">${b} · 0</span></div>
          `).join('')}
        </div>
      </div>
    `).join('');
    el.aclStrip.classList.add('hidden');
    return;
  }

  el.cmpSymbolic.textContent = permsToSymbolic(fileObj.perms);
  el.cmpOctal.textContent = permsToOctal(fileObj.perms);

  if (matchedScope === 'root') {
    el.comparatorDesc.textContent = 'Superuser (root) bypasses standard POSIX triplet checks.';
  } else if (matchedScope === 'acl') {
    el.comparatorDesc.textContent = 'Explicit ACL rule matched — overrides standard POSIX bits below.';
  } else if (matchedScope && testPerm) {
    el.comparatorDesc.textContent = `Checking "${testPerm.toUpperCase()}" bit inside the matched ${matchedScope.toUpperCase()} triplet.`;
  } else if (matchedScope) {
    el.comparatorDesc.textContent = `Matched ${matchedScope.toUpperCase()} triplet — preparing to check requested permission bit.`;
  } else {
    el.comparatorDesc.textContent = `Live preview of "${fileObj.name}" (Owner: ${fileObj.owner} · Group: ${fileObj.group}).`;
  }

  const scopes = [
    { key: 'owner', label: `Owner (${fileObj.owner})` },
    { key: 'group', label: `Group (${fileObj.group})` },
    { key: 'others', label: 'Others (everyone)' }
  ];

  el.bitSlotsGrid.innerHTML = scopes.map(s => {
    const triplet = fileObj.perms[s.key];
    const isMatched = matchedScope === s.key;
    let groupClass = 'slot-group';
    if (isMatched && testPerm) {
      groupClass += isAllowed ? ' is-matched-allow' : ' is-matched-deny';
    } else if (isMatched) {
      groupClass += ' is-matched';
    }

    const bitsHtml = ['r', 'w', 'x'].map((b, idx) => {
      const on = triplet[idx] === b;
      let bitCls = `slot-bit ${on ? 'is-on' : 'is-off'}`;
      if (isMatched && testPerm === b) {
        bitCls += isAllowed ? ' is-testing-allow' : ' is-testing-deny';
      }
      return `
        <div class="${bitCls}">
          <span class="bit-char">${on ? b : '-'}</span>
          <span class="bit-val">${b.toUpperCase()} · ${on ? '1' : '0'}</span>
        </div>
      `;
    }).join('');

    return `
      <div class="${groupClass}">
        <div class="slot-group-header">
          <span class="slot-group-name">${escapeHtml(s.label)}</span>
          <span class="slot-match-tag">${isMatched ? (testPerm ? (isAllowed ? 'ALLOWED' : 'DENIED') : 'MATCHED') : ''}</span>
        </div>
        <div class="slot-bits">${bitsHtml}</div>
      </div>
    `;
  }).join('');

  if (fileObj.acl && fileObj.acl.length > 0) {
    el.aclStrip.classList.remove('hidden');
    el.aclStrip.innerHTML = `
      <div><strong>ACL Entries (${state.selectedModel === 'acl' ? 'ACTIVE' : 'inactive in POSIX mode'}):</strong></div>
      <div>${fileObj.acl.map(a => `<span class="acl-pill ${a.effect}">${escapeHtml(a.user)}: ${a.effect.toUpperCase()} ${a.perm.toUpperCase()}</span>`).join('')}</div>
    `;
  } else {
    el.aclStrip.classList.add('hidden');
  }
}

function renderMatrix() {
  const activeFile = el.inputFile.value.trim().toLowerCase();
  el.matrixTbody.innerHTML = state.files.map(f => {
    const isSelected = f.name.toLowerCase() === activeFile;
    const isNew = state.newlyAddedFile === f.name;
    const renderTripletBtns = (scope) => {
      const t = f.perms[scope];
      return ['r', 'w', 'x'].map((b, idx) => {
        const on = t[idx] === b;
        return `<button type="button" class="bit-btn ${on ? `on-${b}` : ''}" data-toggle-file="${escapeHtml(f.name)}" data-scope="${scope}" data-bit="${b}" title="Toggle ${b.toUpperCase()} for ${scope}">${b.toUpperCase()}</button>`;
      }).join('');
    };

    const aclHtml = f.acl && f.acl.length
      ? f.acl.map(a => `<span class="acl-pill ${a.effect}">${escapeHtml(a.user)}:${a.effect === 'allow' ? '+' : '-'}${a.perm}</span>`).join('')
      : `<span style="color:var(--text-muted);font-size:0.72rem;">—</span>`;

    return `
      <tr data-file="${escapeHtml(f.name)}" class="${isSelected ? 'row-selected' : ''} ${isNew ? 'row-new' : ''}">
        <td>
          <div class="file-cell">
            <svg class="icon-sm" style="color:var(--teal)" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/></svg>
            ${escapeHtml(f.name)}
          </div>
        </td>
        <td>${escapeHtml(f.owner)}</td>
        <td class="mono" style="font-size:0.75rem;color:var(--text-secondary);">${escapeHtml(f.group)}</td>
        <td><div class="rwx-chips">${renderTripletBtns('owner')}</div></td>
        <td><div class="rwx-chips">${renderTripletBtns('group')}</div></td>
        <td><div class="rwx-chips">${renderTripletBtns('others')}</div></td>
        <td class="mono" style="font-size:0.74rem;font-weight:700;">
          ${permsToSymbolic(f.perms)} <span style="color:var(--primary);">(${permsToOctal(f.perms)})</span>
        </td>
        <td>${aclHtml}</td>
        <td>
          <button type="button" class="icon-btn" data-delete-file="${escapeHtml(f.name)}" title="Delete file">
            <svg class="icon-sm" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14H6L5 6"/><path d="M10 11v6"/><path d="M14 11v6"/></svg>
          </button>
        </td>
      </tr>
    `;
  }).join('');
}

function renderUsersGrid() {
  const activeUser = el.inputUser.value.trim().toLowerCase();
  el.usersGrid.innerHTML = state.users.map(u => {
    const isRoot = u.role === 'superuser';
    const isSelected = u.name.toLowerCase() === activeUser;
    return `
      <div class="user-card ${isSelected ? 'selected' : ''}" data-user="${escapeHtml(u.name)}">
        <div class="user-card-left">
          <div class="u-avatar ${isRoot ? 'is-root' : ''}">${escapeHtml(getInitials(u.name))}</div>
          <div style="min-width:0;">
            <div class="u-name">
              ${escapeHtml(u.name)}
              ${isRoot ? '<span class="root-tag">root</span>' : ''}
            </div>
            <div class="u-group">${escapeHtml(u.groups.join(', '))}</div>
          </div>
        </div>
        ${!u.builtIn ? `
          <button type="button" class="icon-btn" data-delete-user="${escapeHtml(u.name)}" title="Remove user">
            <svg class="icon-sm" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
          </button>
        ` : ''}
      </div>
    `;
  }).join('');
}

function renderLogs() {
  el.countLogs.textContent = state.logs.length;
  const filtered = state.logs.filter(item => {
    if (state.logFilter === 'allowed') return item.allowed;
    if (state.logFilter === 'denied') return !item.allowed;
    return true;
  });

  if (!filtered.length) {
    el.logList.innerHTML = `<div class="empty-state">${state.logs.length ? 'No matching log entries for this filter.' : 'No checks recorded yet. Click <strong>Run Access Check</strong> to start logging OS decisions!'}</div>`;
    return;
  }

  el.logList.innerHTML = filtered.map(item => `
    <div class="log-item">
      <span class="log-verdict ${item.allowed ? 'allowed' : 'denied'}">${item.allowed ? 'ALLOWED' : 'DENIED'}</span>
      <div class="log-main">
        <div class="log-query">${escapeHtml(item.user)} → ${escapeHtml(item.file)} [${escapeHtml(item.perm.toUpperCase())}] · ${escapeHtml(item.model.toUpperCase())}</div>
        <div class="log-reason">${escapeHtml(item.rule)} — ${escapeHtml(item.summary)}</div>
      </div>
      <span class="log-time">${escapeHtml(item.time)}</span>
    </div>
  `).join('');
}

function updateNewFileModePreview() {
  const scopes = { owner: ['-', '-', '-'], group: ['-', '-', '-'], others: ['-', '-', '-'] };
  el.addFileForm.querySelectorAll('input[type="checkbox"][data-scope]').forEach(cb => {
    if (cb.checked) {
      const idx = cb.dataset.bit === 'r' ? 0 : cb.dataset.bit === 'w' ? 1 : 2;
      scopes[cb.dataset.scope][idx] = cb.dataset.bit;
    }
  });
  const perms = {
    owner: scopes.owner.join(''),
    group: scopes.group.join(''),
    others: scopes.others.join('')
  };
  el.newFileModePreview.textContent = `${permsToSymbolic(perms)} (${permsToOctal(perms)})`;
  return perms;
}

/* ------------------ Animation Controller ------------------ */
function clearTimers() {
  sim.timerIds.forEach(id => clearTimeout(id));
  sim.timerIds = [];
}

function setStageStatus(mode, label, subtitle) {
  el.stageStatusPill.className = `status-pill status-${mode}`;
  el.stageStatusText.textContent = label;
  if (subtitle) el.stageSubtitle.innerHTML = subtitle;
}

function movePacket(pct, stateClass = '') {
  el.highwayFill.style.width = `${pct}%`;
  el.highwayFill.className = `highway-fill ${stateClass}`;
  el.requestPacket.style.left = `${pct}%`;
  el.requestPacket.style.transform = `translateX(-${pct}%)`;
  el.requestPacket.className = `request-packet ${stateClass}`;
}

function appendTrace(text, type = 'info') {
  const line = document.createElement('span');
  line.className = `trace-${type}`;
  line.textContent = `${text}\n`;
  el.kernelTrace.appendChild(line);
  el.kernelTrace.scrollTop = el.kernelTrace.scrollHeight;
}

function resetStageVisuals() {
  clearTimers();
  sim.isRunning = false;
  sim.currentStepIdx = -1;
  renderInitialPipeline();
  movePacket(0, '');
  el.kernelTrace.innerHTML = `<span class="trace-info"># AccessGuard OS Kernel v1.0 ready. Press "Run Access Check" to trace a request.\n</span>`;
  el.verdictBanner.className = 'verdict-banner verdict-idle';
  el.verdictIconWrap.innerHTML = `
    <svg class="verdict-svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
      <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
    </svg>`;
  el.verdictKicker.textContent = 'Awaiting execution';
  el.verdictTitle.textContent = 'Run an access check to see the OS verdict';
  el.verdictReason.textContent = 'The engine will verify the user, inspect file metadata, match Owner/Group/Others (or ACL), and clearly explain why access is allowed or denied.';
  el.verdictTip.classList.add('hidden');
  el.btnReplay.classList.add('hidden');
  setStageStatus('idle', 'Ready', 'Ready to simulate — click <strong>Run Access Check</strong> to inspect every kernel step.');
  el.btnStepMode.innerHTML = `
    <svg class="icon-sm" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
      <polygon points="5 4 15 12 5 20 5 4"/><line x1="19" y1="5" x2="19" y2="19"/>
    </svg>
    Step-by-step`;
}

function applyStepVisual(plan, idx) {
  const step = plan.steps[idx];
  const card = el.pipelineSteps.querySelector(`[data-step-idx="${idx}"]`);
  if (!card) return;

  // Update card state & text
  card.className = 'p-step';
  if (step.outcome === 'pass') card.classList.add('is-pass');
  else if (step.outcome === 'fail') card.classList.add('is-fail');
  else if (step.outcome === 'skip') card.classList.add('is-skip');

  const iconEl = card.querySelector('.p-step-icon');
  if (step.outcome === 'pass') iconEl.textContent = '✓';
  else if (step.outcome === 'fail') iconEl.textContent = '✕';
  else iconEl.textContent = '—';

  card.querySelector('.p-step-detail').textContent = step.detail;
  card.querySelector('.p-step-meta').innerHTML = step.tags.map(t => `<span class="meta-tag">${escapeHtml(t)}</span>`).join('');

  // Packet movement
  const pktState = step.outcome === 'fail' ? 'is-denied' : idx === 5 && plan.allowed ? 'is-allowed' : 'is-checking';
  movePacket(step.packetPct, pktState);

  // Update Bit Comparator progressively
  if (idx === 2 && plan.fileObj) {
    renderBitComparator(plan.fileObj, null, null, null);
  } else if (idx === 3 && plan.fileObj) {
    renderBitComparator(plan.fileObj, plan.matchedScope, null, null);
  } else if (idx >= 4 && plan.fileObj) {
    renderBitComparator(plan.fileObj, plan.matchedScope, plan.perm, plan.allowed);
  }

  // Kernel trace log line
  appendTrace(step.trace, step.traceType || 'info');
}

function finalizeVerdict(plan) {
  sim.isRunning = false;
  sim.manualMode = false;
  el.btnReplay.classList.remove('hidden');
  el.btnStepMode.innerHTML = `
    <svg class="icon-sm" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
      <polygon points="5 4 15 12 5 20 5 4"/><line x1="19" y1="5" x2="19" y2="19"/>
    </svg>
    Step-by-step`;

  if (plan.allowed) {
    setStageStatus('allowed', 'Allowed', `Completed: <strong>${escapeHtml(plan.userName)}</strong> is <strong>allowed</strong> to ${PERM_INFO[plan.perm].name.toLowerCase()} <code>${escapeHtml(plan.fileName)}</code>.`);
    el.verdictBanner.className = 'verdict-banner verdict-allowed';
    el.verdictIconWrap.innerHTML = `
      <svg class="verdict-svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round">
        <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
        <path d="M9 12l2 2 4-4"/>
      </svg>`;
    el.verdictKicker.textContent = `Access Granted · Rule: ${plan.shortRule}`;
    el.verdictTitle.textContent = `ALLOWED — ${plan.userName} can ${PERM_INFO[plan.perm].name} ${plan.fileName}`;
    movePacket(100, 'is-allowed');
  } else {
    setStageStatus('denied', 'Denied', `Completed: <strong>${escapeHtml(plan.userName)}</strong> is <strong>denied</strong> ${PERM_INFO[plan.perm].name.toLowerCase()} access to <code>${escapeHtml(plan.fileName)}</code>.`);
    el.verdictBanner.className = 'verdict-banner verdict-denied';
    el.verdictIconWrap.innerHTML = `
      <svg class="verdict-svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round">
        <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
        <line x1="15" y1="9" x2="9" y2="15"/>
        <line x1="9" y1="9" x2="15" y2="15"/>
      </svg>`;
    el.verdictKicker.textContent = `Access Denied · Reason: ${plan.shortRule}`;
    el.verdictTitle.textContent = `DENIED — ${plan.userName} cannot ${PERM_INFO[plan.perm].name} ${plan.fileName}`;
    movePacket(plan.steps[plan.steps.length - 1].packetPct, 'is-denied');
  }

  el.verdictReason.textContent = plan.finalReason;
  if (plan.tip) {
    el.verdictTip.textContent = plan.tip;
    el.verdictTip.classList.remove('hidden');
  }

  // Record in Audit Log
  state.logs.unshift({
    time: formatNow(),
    user: plan.userName,
    file: plan.fileName,
    perm: plan.perm,
    model: plan.model,
    allowed: plan.allowed,
    rule: plan.shortRule,
    summary: plan.allowed
      ? `${PERM_INFO[plan.perm].name} access permitted`
      : `${PERM_INFO[plan.perm].name} access blocked`
  });
  if (state.logs.length > 40) state.logs.pop();
  saveState();
  renderLogs();
}

function startSimulation(autoPlay = true) {
  const userName = el.inputUser.value.trim();
  const fileName = el.inputFile.value.trim();

  if (!userName || !fileName) {
    showToast('Please enter both a User Name and File Name.', 'error');
    return;
  }

  resetStageVisuals();
  const plan = buildSimulationPlan(userName, fileName, state.selectedPerm, state.selectedModel);
  sim.plan = plan;
  sim.isRunning = true;
  sim.manualMode = !autoPlay;
  sim.currentStepIdx = -1;

  el.kernelTrace.innerHTML = '';
  appendTrace(`# Starting ${plan.model.toUpperCase()} access control check for (${plan.userName}, ${plan.fileName}, ${plan.perm.toUpperCase()})`, 'info');
  setStageStatus('running', 'Checking…', `Running kernel access check for <strong>${escapeHtml(plan.userName)}</strong> → <code>${escapeHtml(plan.fileName)}</code>...`);
  el.verdictBanner.className = 'verdict-banner verdict-running';
  el.verdictKicker.textContent = 'Evaluation in progress';
  el.verdictTitle.textContent = 'Inspecting security rules step by step…';
  el.verdictReason.textContent = autoPlay
    ? 'Watch each step highlight above as the OS checks identity and permission bits.'
    : 'Manual step mode active — click "Next step" to advance one check at a time.';
  el.verdictTip.classList.add('hidden');

  if (!autoPlay) {
    el.btnStepMode.innerHTML = `
      <svg class="icon-sm" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
        <polygon points="5 4 15 12 5 20 5 4"/><line x1="19" y1="5" x2="19" y2="19"/>
      </svg>
      Next step (1/6)`;
    advanceManualStep();
    return;
  }

  const baseDelay = Math.round(720 / state.speed);
  const activeLead = Math.round(baseDelay * 0.42);

  plan.steps.forEach((step, idx) => {
    const startAt = idx * baseDelay;
    // Highlight as actively running
    sim.timerIds.push(setTimeout(() => {
      const card = el.pipelineSteps.querySelector(`[data-step-idx="${idx}"]`);
      if (card && step.outcome !== 'skip') {
        card.classList.add('is-active');
        card.querySelector('.p-step-detail').textContent = 'Checking…';
      }
    }, startAt));

    // Resolve step
    sim.timerIds.push(setTimeout(() => {
      sim.currentStepIdx = idx;
      applyStepVisual(plan, idx);
      if (idx === plan.steps.length - 1) {
        finalizeVerdict(plan);
      }
    }, startAt + activeLead));
  });
}

function advanceManualStep() {
  if (!sim.plan) return;
  const nextIdx = sim.currentStepIdx + 1;
  if (nextIdx >= sim.plan.steps.length) return;

  sim.currentStepIdx = nextIdx;
  applyStepVisual(sim.plan, nextIdx);

  if (nextIdx === sim.plan.steps.length - 1) {
    finalizeVerdict(sim.plan);
  } else {
    el.btnStepMode.innerHTML = `
      <svg class="icon-sm" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
        <polygon points="5 4 15 12 5 20 5 4"/><line x1="19" y1="5" x2="19" y2="19"/>
      </svg>
      Next step (${nextIdx + 2}/6)`;
  }
}

/* ------------------ Apply Preset / Try Different ------------------ */
function applyPreset(preset, runImmediately = true) {
  el.inputUser.value = preset.user;
  el.inputFile.value = preset.file;
  setPermission(preset.perm);
  setModel(preset.model);
  renderInputsMetadata();
  if (runImmediately) {
    startSimulation(true);
  }
}

function setPermission(perm) {
  state.selectedPerm = perm;
  document.querySelectorAll('.perm-card').forEach(btn => {
    const active = btn.dataset.perm === perm;
    btn.classList.toggle('active', active);
    btn.setAttribute('aria-checked', String(active));
  });
  renderInputsMetadata();
}

function setModel(model) {
  state.selectedModel = model;
  document.querySelectorAll('.seg-btn').forEach(btn => {
    const active = btn.dataset.model === model;
    btn.classList.toggle('active', active);
    btn.setAttribute('aria-selected', String(active));
  });
  el.modelHint.textContent = model === 'acl' ? 'Checks ACL overrides first' : 'Standard Unix bits';
  renderInputsMetadata();
}

function switchExplorerTab(tabName) {
  document.querySelectorAll('.exp-tab').forEach(t => {
    const active = t.dataset.expTab === tabName;
    t.classList.toggle('active', active);
    t.setAttribute('aria-selected', String(active));
  });
  document.querySelectorAll('.exp-panel').forEach(p => {
    p.classList.toggle('active', p.id === `panel-${tabName}`);
  });
}

/* ------------------ Event Binding ------------------ */
function bindEvents() {
  // Presets click
  el.presetsList.addEventListener('click', (e) => {
    const btn = e.target.closest('[data-preset]');
    if (!btn) return;
    const preset = PRESETS.find(p => p.id === btn.dataset.preset);
    if (preset) applyPreset(preset, true);
  });

  // Main form submit -> Run Access Check
  el.accessForm.addEventListener('submit', (e) => {
    e.preventDefault();
    startSimulation(true);
  });

  // Input changes refresh metadata live
  el.inputUser.addEventListener('input', () => {
    sim.plan = null;
    renderInputsMetadata();
  });
  el.inputFile.addEventListener('input', () => {
    sim.plan = null;
    renderInputsMetadata();
  });

  // Quick chips
  el.userQuickChips.addEventListener('click', (e) => {
    const chip = e.target.closest('[data-pick-user]');
    if (!chip) return;
    el.inputUser.value = chip.dataset.pickUser;
    sim.plan = null;
    renderInputsMetadata();
  });

  el.fileQuickChips.addEventListener('click', (e) => {
    const chip = e.target.closest('[data-pick-file]');
    if (!chip) return;
    el.inputFile.value = chip.dataset.pickFile;
    sim.plan = null;
    renderInputsMetadata();
  });

  // Permission selector cards
  document.querySelectorAll('.perm-card').forEach(btn => {
    btn.addEventListener('click', () => {
      sim.plan = null;
      setPermission(btn.dataset.perm);
    });
  });

  // Model toggle
  document.querySelectorAll('.seg-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      sim.plan = null;
      setModel(btn.dataset.model);
    });
  });

  // Speed buttons
  document.querySelectorAll('.speed-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      state.speed = parseFloat(btn.dataset.speed);
      document.querySelectorAll('.speed-btn').forEach(b => b.classList.toggle('active', b === btn));
    });
  });

  // Step-by-step manual button
  el.btnStepMode.addEventListener('click', () => {
    if (sim.manualMode && sim.plan && sim.currentStepIdx < sim.plan.steps.length - 1) {
      advanceManualStep();
    } else {
      startSimulation(false);
    }
  });

  // Replay
  el.btnReplay.addEventListener('click', () => startSimulation(true));

  // Try different input (cycles presets cleanly)
  const tryDifferent = () => {
    presetCursor = (presetCursor + 1) % PRESETS.length;
    applyPreset(PRESETS[presetCursor], true);
  };
  el.btnRandomInput.addEventListener('click', tryDifferent);
  el.btnTryNext.addEventListener('click', tryDifferent);

  // Header Guide button
  el.btnHeaderGuide.addEventListener('click', () => {
    switchExplorerTab('guide');
    document.querySelector('.explorer-card').scrollIntoView({ behavior: 'smooth', block: 'start' });
  });

  // Header Reset button
  el.btnHeaderReset.addEventListener('click', () => {
    localStorage.removeItem(STORAGE_KEY);
    state.users = clone(DEFAULT_USERS);
    state.files = clone(DEFAULT_FILES);
    state.logs = [];
    state.logFilter = 'all';
    state.newlyAddedFile = null;
    sim.plan = null;
    el.inputUser.value = 'akshay';
    el.inputFile.value = 'os_lab.c';
    setPermission('r');
    setModel('posix');
    document.querySelectorAll('[data-add-tab]').forEach(b => {
      const isUser = b.dataset.addTab === 'user';
      b.classList.toggle('active', isUser);
      b.setAttribute('aria-selected', String(isUser));
    });
    el.addUserForm.classList.add('active');
    el.addFileForm.classList.remove('active');
    switchExplorerTab('matrix');
    renderDatalistsAndChips();
    renderMatrix();
    renderUsersGrid();
    renderLogs();
    resetStageVisuals();
    renderInputsMetadata();
    showToast('Simulation reset to default lab setup.', 'success');
  });

  // Add User / Add File tab switcher
  document.querySelectorAll('[data-add-tab]').forEach(btn => {
    btn.addEventListener('click', () => {
      const target = btn.dataset.addTab;
      document.querySelectorAll('[data-add-tab]').forEach(b => {
        b.classList.toggle('active', b === btn);
        b.setAttribute('aria-selected', String(b === btn));
      });
      el.addUserForm.classList.toggle('active', target === 'user');
      el.addFileForm.classList.toggle('active', target === 'file');
    });
  });

  // Live preview of POSIX mode checkboxes
  el.addFileForm.querySelectorAll('input[type="checkbox"][data-scope]').forEach(cb => {
    cb.addEventListener('change', updateNewFileModePreview);
  });

  // Add User Submit
  el.addUserForm.addEventListener('submit', (e) => {
    e.preventDefault();
    const rawName = el.newUserName.value.trim().toLowerCase().replace(/[^a-z0-9_-]/g, '');
    if (!rawName) {
      showToast('Enter a valid user name (letters, numbers, _ or -).', 'error');
      return;
    }
    if (findUser(rawName)) {
      showToast(`User "${rawName}" already exists.`, 'error');
      return;
    }
    const group = el.newUserGroup.value;
    const role = el.newUserRole.value;
    state.users.push({
      name: rawName,
      group,
      groups: [group],
      role,
      builtIn: false
    });
    saveState();
    el.newUserName.value = '';
    el.inputUser.value = rawName;
    sim.plan = null;
    resetStageVisuals();
    renderDatalistsAndChips();
    renderUsersGrid();
    renderInputsMetadata();
    showToast(`Added user "${rawName}" (${group}). Ready to test!`, 'success');
  });

  // Add File Submit
  el.addFileForm.addEventListener('submit', (e) => {
    e.preventDefault();
    const rawName = el.newFileName.value.trim().replace(/\s+/g, '_');
    if (!rawName) {
      showToast('Enter a valid file name.', 'error');
      return;
    }
    if (findFile(rawName)) {
      showToast(`File "${rawName}" already exists.`, 'error');
      return;
    }
    const perms = updateNewFileModePreview();
    const acl = [];
    const aclUser = el.newFileAclUser.value;
    if (aclUser) {
      acl.push({
        user: aclUser,
        effect: el.newFileAclEffect.value,
        perm: el.newFileAclPerm.value
      });
    }

    state.files.push({
      name: rawName,
      owner: el.newFileOwner.value,
      group: el.newFileGroup.value,
      perms,
      acl
    });
    state.newlyAddedFile = rawName;
    saveState();
    el.newFileName.value = '';
    el.newFileAclUser.value = '';
    el.inputFile.value = rawName;
    sim.plan = null;
    resetStageVisuals();
    renderDatalistsAndChips();
    renderMatrix();
    renderInputsMetadata();
    switchExplorerTab('matrix');
    showToast(`Created "${rawName}" (${permsToSymbolic(perms)}).`, 'success');
    setTimeout(() => { state.newlyAddedFile = null; }, 1400);
  });

  // Explorer tabs
  document.querySelectorAll('.exp-tab').forEach(btn => {
    btn.addEventListener('click', () => switchExplorerTab(btn.dataset.expTab));
  });

  // Matrix row select, live bit toggle, delete file
  el.matrixTbody.addEventListener('click', (e) => {
    const bitBtn = e.target.closest('[data-toggle-file]');
    if (bitBtn) {
      e.stopPropagation();
      const file = findFile(bitBtn.dataset.toggleFile);
      if (!file) return;
      const scope = bitBtn.dataset.scope;
      const bit = bitBtn.dataset.bit;
      file.perms[scope] = toggleBit(file.perms[scope], bit);
      saveState();
      renderMatrix();
      renderInputsMetadata();
      if (!sim.isRunning && el.inputFile.value.trim().toLowerCase() === file.name.toLowerCase()) {
        sim.plan = null;
        renderBitComparator(file, null, null, null);
      }
      showToast(`Updated ${file.name} → ${permsToSymbolic(file.perms)} (${permsToOctal(file.perms)})`, 'success');
      return;
    }

    const delBtn = e.target.closest('[data-delete-file]');
    if (delBtn) {
      e.stopPropagation();
      const name = delBtn.dataset.deleteFile;
      if (state.files.length <= 1) {
        showToast('Keep at least one file in the simulation.', 'error');
        return;
      }
      state.files = state.files.filter(f => f.name !== name);
      saveState();
      if (el.inputFile.value.trim() === name) {
        el.inputFile.value = state.files[0].name;
      }
      renderDatalistsAndChips();
      renderMatrix();
      renderInputsMetadata();
      showToast(`Removed file "${name}".`);
      return;
    }

    const row = e.target.closest('tr[data-file]');
    if (row) {
      el.inputFile.value = row.dataset.file;
      sim.plan = null;
      renderInputsMetadata();
    }
  });

  // Users grid select & delete
  el.usersGrid.addEventListener('click', (e) => {
    const delBtn = e.target.closest('[data-delete-user]');
    if (delBtn) {
      e.stopPropagation();
      const name = delBtn.dataset.deleteUser;
      state.users = state.users.filter(u => u.name !== name);
      saveState();
      if (el.inputUser.value.trim() === name) {
        el.inputUser.value = state.users[0].name;
      }
      renderDatalistsAndChips();
      renderUsersGrid();
      renderInputsMetadata();
      showToast(`Removed user "${name}".`);
      return;
    }

    const card = e.target.closest('[data-user]');
    if (card) {
      el.inputUser.value = card.dataset.user;
      sim.plan = null;
      renderInputsMetadata();
    }
  });

  // Audit Log filters & clear
  document.querySelectorAll('[data-log-filter]').forEach(btn => {
    btn.addEventListener('click', () => {
      state.logFilter = btn.dataset.logFilter;
      document.querySelectorAll('[data-log-filter]').forEach(b => b.classList.toggle('active', b === btn));
      renderLogs();
    });
  });

  el.btnClearLog.addEventListener('click', () => {
    state.logs = [];
    saveState();
    renderLogs();
    showToast('Audit log cleared.');
  });
}

/* ------------------ Init ------------------ */
function init() {
  cacheElements();
  loadState();
  renderPresets();
  renderDatalistsAndChips();
  renderInitialPipeline();
  updateNewFileModePreview();
  el.inputUser.value = 'akshay';
  el.inputFile.value = 'os_lab.c';
  renderMatrix();
  renderUsersGrid();
  renderLogs();
  resetStageVisuals();
  renderInputsMetadata();
  bindEvents();

  // Auto-run the first clean demo once on load so the screen immediately comes alive!
  setTimeout(() => {
    startSimulation(true);
  }, 550);
}

document.addEventListener('DOMContentLoaded', init);
