import assert from 'node:assert/strict';
import { test } from 'node:test';

import {
  changeMode, loosensPolicy, matchesPolicy, modelCoverage, policyChanged, policyPayload, previewRule, type PolicyCell, type Rule,
} from '#src/lib/policy-rules.ts';

const globalRule: Rule = { mode: 'auto', onTimeout: 'allow', syncHumanTimeoutSeconds: null, asyncHumanTimeoutSeconds: 600 };
const inherited = { mode: 'auto', onTimeout: 'allow', syncHumanTimeoutSeconds: 90, asyncHumanTimeoutSeconds: 600 } as const;
const cell: PolicyCell = {
  scope: 'workstation', revision: 'edit-base', agentAsk: false, agentDisabled: false, inherited,
  explicit: { mode: '', syncHumanTimeoutSeconds: 30, asyncHumanTimeoutSeconds: null },
  effective: { ...inherited, syncHumanTimeoutSeconds: 30 },
};
const edit = { tool: 'read_file', cell, global: globalRule, rule: cell.explicit };

test('policy filters separate saved explicit settings, effective changes and Agent restrictions', () => {
  const equal = { ...cell, explicit: globalRule, effective: inherited };
  assert.equal(matchesPolicy(equal, 'configured'), true);
  assert.equal(matchesPolicy(equal, 'different'), false);
  assert.equal(matchesPolicy(cell, 'configured'), true);
  assert.equal(matchesPolicy(cell, 'different'), true);
  const forced: PolicyCell = {
    ...cell, agentAsk: true, effective: { mode: 'ask', syncHumanTimeoutSeconds: 90, asyncHumanTimeoutSeconds: 600 },
    explicit: { mode: '', syncHumanTimeoutSeconds: null, asyncHumanTimeoutSeconds: null },
  };
  assert.equal(matchesPolicy(forced, 'configured'), false);
  assert.equal(matchesPolicy(forced, 'different'), true);
  assert.equal(matchesPolicy(forced, 'restricted'), true);
  assert.equal(matchesPolicy({ ...forced, unsupported: true }, 'all'), false);
});

test('a changed default revision or host restriction invalidates an open policy draft', () => {
  assert.equal(policyChanged(cell, { ...cell, revision: 'changed' }), true);
  assert.equal(policyChanged(cell, { ...cell, agentDisabled: true }), true);
  assert.equal(policyChanged(cell, { ...cell, unsupported: true }), true);
  assert.equal(policyChanged(cell, cell), false);
});

test('model coverage counts effective device and tool pairs, excluding defaults and forced review', () => {
  const global = { ...cell, scope: '*', explicit: globalRule };
  const forced = { ...cell, scope: 'other', agentAsk: true, effective: { ...cell.effective, mode: 'ask' as const } };
  const tools = [{ cells: [global, cell, forced] }, { cells: [global, cell, forced] }];
  assert.deepEqual(modelCoverage([{ tools }]), { devices: 1, rules: 2 });
});

test('permission warnings cover inherited expiry decisions and both independent human deadlines', () => {
  const preview = (rule: Rule) => loosensPolicy({ ...edit, rule });
  assert.equal(preview({ ...cell.explicit, syncHumanTimeoutSeconds: 29 }), true);
  assert.equal(preview({ ...cell.explicit, asyncHumanTimeoutSeconds: 599 }), true);
  assert.equal(preview({ ...cell.explicit, syncHumanTimeoutSeconds: null }), false);
  const deny = changeMode(cell.explicit, 'auto', inherited);
  assert.equal(deny.onTimeout, 'deny');
  assert.equal(preview({ ...deny, syncHumanTimeoutSeconds: 1 }), false);
  assert.equal(loosensPolicy({ ...edit, cell: { ...cell, explicit: deny } }), true);
});

test('mode changes keep the original revision, remove incompatible fields and respect host restrictions', () => {
  const model = changeMode(cell.explicit, 'auto', inherited);
  assert.deepEqual(policyPayload({ ...edit, rule: changeMode(model, 'allow', inherited) }), {
    tool: 'read_file', mode: 'allow', syncHumanTimeoutSeconds: null, asyncHumanTimeoutSeconds: null, expectedRevision: 'edit-base',
  });
  const hostAsk = previewRule(cell.explicit, { ...cell, agentAsk: true });
  assert.deepEqual(hostAsk, { mode: 'ask', syncHumanTimeoutSeconds: 30, asyncHumanTimeoutSeconds: 600 });
  assert.equal(previewRule(model, { ...cell, agentAsk: true, agentDisabled: true }).mode, 'deny');
});

test('capability cells skip unsupported scopes in coverage and treat default ask relaxation as loosening', () => {
  const unsupported: PolicyCell = {
    scope: 'nas-without-cap', revision: '', agentAsk: false, agentDisabled: false, unsupported: true,
    inherited: { mode: 'ask', syncHumanTimeoutSeconds: 90, asyncHumanTimeoutSeconds: 1800 },
    explicit: { mode: '', syncHumanTimeoutSeconds: null, asyncHumanTimeoutSeconds: null },
    effective: { mode: 'auto', onTimeout: 'deny', syncHumanTimeoutSeconds: 90, asyncHumanTimeoutSeconds: 1800 },
  };
  const capAuto: PolicyCell = {
    scope: 'nas', revision: 'cap-rev', agentAsk: false, agentDisabled: false,
    inherited: { mode: 'ask', syncHumanTimeoutSeconds: 90, asyncHumanTimeoutSeconds: 1800 },
    explicit: { mode: 'auto', onTimeout: 'deny', syncHumanTimeoutSeconds: null, asyncHumanTimeoutSeconds: null },
    effective: { mode: 'auto', onTimeout: 'deny', syncHumanTimeoutSeconds: 90, asyncHumanTimeoutSeconds: 1800 },
  };
  assert.deepEqual(modelCoverage([{ tools: [{ cells: [unsupported, capAuto] }] }]), { devices: 1, rules: 1 });

  const capDefaultCell: PolicyCell = {
    scope: 'nas', revision: 'cap-rev', agentAsk: false, agentDisabled: false,
    inherited: { mode: 'ask', syncHumanTimeoutSeconds: 90, asyncHumanTimeoutSeconds: 1800 },
    explicit: { mode: '', syncHumanTimeoutSeconds: null, asyncHumanTimeoutSeconds: null },
    effective: { mode: 'ask', syncHumanTimeoutSeconds: 90, asyncHumanTimeoutSeconds: 1800 },
  };
  const emptyGlobal: Rule = { mode: '', syncHumanTimeoutSeconds: null, asyncHumanTimeoutSeconds: null };
  assert.equal(loosensPolicy({ tool: 'cap.k3s_logs', cell: capDefaultCell, global: emptyGlobal, rule: changeMode(capDefaultCell.explicit, 'allow', capDefaultCell.inherited) }), true);
  assert.equal(loosensPolicy({ tool: 'cap.k3s_logs', cell: capDefaultCell, global: emptyGlobal, rule: changeMode(capDefaultCell.explicit, 'auto', capDefaultCell.inherited) }), true);
  assert.equal(loosensPolicy({ tool: 'cap.k3s_logs', cell: capDefaultCell, global: emptyGlobal, rule: changeMode(capDefaultCell.explicit, 'deny', capDefaultCell.inherited) }), false);
});
