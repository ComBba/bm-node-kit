'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const queue = require('../queue/lab.cjs');

function trial(request = 'clip-001') {
  return {
    request, input: '1'.repeat(64), model: '2'.repeat(64), workflow: '3'.repeat(64),
    post: '4'.repeat(64), width: 160, height: 96, fps: 12, frames: 24
  };
}

test('Python 검수 도구와 같은 ID로 작업을 재접수한다', async () => {
  const row = trial();
  const calls = [];
  const stub = { add: async (...args) => { calls.push(args); return { id: args[2].jobId }; } };
  assert.equal(queue.keyOf(row), '62eb62c9fedb7ed342f591413b7441aca8890643c94230e74f93a9034f756871');
  const key = await queue.enqueue(stub, row);
  assert.equal(await queue.enqueue(stub, Object.fromEntries(Object.entries(row).reverse())), key);
  assert.notEqual(await queue.enqueue(stub, trial('clip-002')), key);
  assert.equal(calls.length, 3);
  for (const [kind, data, opts] of calls) {
    assert.equal(kind, 'render');
    assert.equal(opts.jobId, queue.keyOf(data));
    assert.equal(opts.attempts, 3);
    assert.equal(opts.removeOnComplete, false);
    assert.equal(opts.removeOnFail, false);
    assert.equal(opts.backoff.type, 'exponential');
  }
});

test('다른 필드와 경로 또는 잘못된 프레임을 받지 않는다', () => {
  for (const part of [{path: '/example'}, {input: '../input'}, {input: '1'}, {fps: 0},
                      {request: 'other:job'}, {width: 1.5}, {height: true}, {frames: -1}]) {
    assert.throws(() => queue.keyOf({...trial(), ...part}));
  }
});

test('앱이 만든 Unix 소켓 외에는 큐에 연결하지 않는다', () => {
  for (const value of ['redis://example.invalid', '127.0.0.1', '/not-a-socket', undefined]) {
    assert.throws(() => queue.connection(value));
  }
});

test('워커마다 노드, 장치 순서, 내부 API 포트와 작업 폴더가 분리된다', () => {
  const workers = queue.profiles();
  assert.deepEqual(workers.map(({worker, node, slot, port}) => [worker, node, slot, port]), [
    ['w01', 'node01', 0, 8188], ['w02', 'node01', 1, 8189], ['w03', 'node02', 0, 8188]
  ]);
  assert.equal(new Set(workers.map(r => r.folder)).size, 3);
  assert.ok(workers.every(r => r.endpoint === 'http://127.0.0.1:' + r.port));
});

test('완료와 실패가 겹치거나 누락되면 복원 검증에 실패한다', () => {
  const ids = [queue.keyOf(trial()), queue.keyOf(trial('bad'))];
  const report = queue.reconcile(ids, [ids[0]], [ids[1]], [ids[0]]);
  assert.deepEqual(report, {requested: 2, completed: 1, failed: 1, lost: 0, duplicate: 0});
  for (const row of [[[ids[0]], [], []], [[ids[0]], ids, [ids[0]]],
                     [ids, [], [...ids, ids[0]]], [[], ids, ids], [ids, [], [ids[1]]]]) {
    assert.throws(() => queue.reconcile(ids, ...row));
  }
});
