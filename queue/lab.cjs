'use strict';
// Redis 연결은 개별 시험이 만든 비공개 Unix 소켓으로 제한한다.
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const limits = { width: 16384, height: 16384, fps: 240, frames: 864000 };
const signatures = ['input', 'model', 'workflow', 'post'];
const fields = [...signatures, ...Object.keys(limits), 'request'].sort();

function keyOf(row) {
  assert.deepEqual(Object.keys(row).sort(), fields);
  assert(typeof row.request === 'string' && /^[a-z0-9-]{1,64}$/.test(row.request));
  for (const key of signatures) {
    assert(typeof row[key] === 'string' && /^[0-9a-f]{64}$/.test(row[key]));
  }
  for (const [key, limit] of Object.entries(limits)) {
    assert(Number.isInteger(row[key]) && row[key] > 0 && row[key] <= limit);
  }
  return crypto.createHash('sha256').update(JSON.stringify(row, fields)).digest('hex');
}

async function enqueue(queue, row) {
  const jobId = keyOf(row);
  const job = await queue.add('render', row, {
    jobId, attempts: 3, backoff: {type: 'exponential', delay: 250},
    removeOnComplete: false, removeOnFail: false
  });
  assert.equal(job.id, jobId);
  return jobId;
}

function connection(socket) {
  assert(typeof socket === 'string' && path.isAbsolute(socket));
  assert.equal(path.basename(socket), 'queue.sock');
  const parent = path.dirname(socket);
  assert.equal(fs.realpathSync(parent), parent);
  assert(/^bm-redis-lab-[A-Za-z0-9_-]+$/.test(path.basename(parent)));
  const dir = fs.lstatSync(parent);
  const file = fs.lstatSync(socket);
  assert(dir.isDirectory() && file.isSocket());
  for (const value of [dir, file]) {
    assert(value.uid === process.getuid() && (value.mode & 0o077) === 0);
  }
  return {path: socket, maxRetriesPerRequest: null, enableReadyCheck: true,
          retryStrategy: attempt => attempt > 5 ? null : 200 * attempt};
}

function profiles() {
  return ['w01', 'w02', 'w03'].map((worker, i) => {
    const node = i === 2 ? 'node02' : 'node01';
    const slot = i === 1 ? 1 : 0;
    const port = 8188 + slot;
    return {worker, node, slot, port, folder: worker, endpoint: 'http://127.0.0.1:' + port};
  });
}

function reconcile(requested, completed, failed, receipts) {
  for (const list of [requested, completed, failed, receipts]) {
    assert.equal(new Set(list).size, list.length);
    assert(list.every(value => typeof value === 'string' && /^[0-9a-f]{64}$/.test(value)));
  }
  assert.deepEqual([...requested].sort(), [...completed, ...failed].sort());
  assert.deepEqual([...completed].sort(), [...receipts].sort());
  return {requested: requested.length, completed: completed.length, failed: failed.length,
          lost: 0, duplicate: 0};
}

module.exports = {keyOf, enqueue, profiles, connection, reconcile};
