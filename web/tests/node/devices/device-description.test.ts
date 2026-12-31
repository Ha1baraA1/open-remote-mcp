import assert from 'node:assert/strict';
import { test } from 'node:test';

import {
  deviceDescription,
  maxDeviceDescriptionBytes,
  recommendedDeviceDescriptionBytes,
  trimUnicodeEnd,
} from '#src/lib/device-description.ts';

test('device description byte count and single-line check mirror server normalization', () => {
  assert.equal(maxDeviceDescriptionBytes, 256);
  assert.equal(recommendedDeviceDescriptionBytes, 100);
  assert.deepEqual(deviceDescription('\u0085\u2028 useful \r\n\u2029'), {
    normalized: 'useful', bytes: 6, hasControlChars: false,
  });
  assert.deepEqual(deviceDescription('\ufeffx\ufeff'), {
    normalized: '\ufeffx\ufeff', bytes: 7, hasControlChars: false,
  });
  assert.equal(deviceDescription(' \r\n ').bytes, 0);
  assert.equal(deviceDescription('中'.repeat(85) + 'a').bytes, maxDeviceDescriptionBytes);
  assert.equal(deviceDescription('中'.repeat(85) + 'ab').bytes, maxDeviceDescriptionBytes + 1);
  for (const separator of ['\n', '\r', '\t', '\x00', '\x1f', '\x7f', '\u0080', '\u0085', '\u009f', '\u2028', '\u2029']) {
    assert.equal(deviceDescription('a' + separator + 'b').hasControlChars, true, JSON.stringify(separator));
  }
  assert.equal(deviceDescription('nbsp\u00a0allowed').hasControlChars, false);
});

test('context text preserves indentation and trims only trailing Unicode whitespace', () => {
  assert.equal(trimUnicodeEnd('  body\ufeff \n\u0085'), '  body\ufeff');
  assert.equal(trimUnicodeEnd('\u0085\u2028\u2029'), '');
});
