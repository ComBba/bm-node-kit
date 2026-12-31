'use strict';
// 임시 Unix 소켓에만 연결한다. 합성 작업의 중단과 복원을 별도 프로세스로 시험한다.
const assert = require('node:assert/strict');
const { execFile } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const { setTimeout: sleep } = require('node:timers/promises');
const { Queue, Worker } = require('bullmq');
const lab = require('./lab.cjs');

function encode(job) {
  return JSON.stringify(job, Object.keys(job).sort());
}

async function waitFor(test) {
  const end = Date.now() + 180000;
  while (!await test()) {
    assert(Date.now() < end, 'TIMEOUT');
    await sleep(200);
  }
}

function render(binary, root, worker, row) {
  const args = ['-B', '-m', 'bmkit.rehearsal', '--lab', '--folder', root, '--worker', worker];
  return new Promise((resolve, reject) => {
    const child = execFile(binary, args, { timeout: 120000, maxBuffer: 4096 }, (err, stdout) => {
      if (err) return reject(new Error('RENDER'));
      try {
        const receipt = JSON.parse(stdout);
        assert.equal(receipt.output.job_id, lab.keyOf(row));
        resolve(receipt);
      } catch {
        reject(new Error('RECEIPT'));
      }
    });
    child.stdin.on('error', () => reject(new Error('SUBMIT')));
    child.stdin.end(encode(row));
  });
}

async function summary(queue, dead, root, requested) {
  const ok = await queue.getCompleted();
  const failed = await queue.getFailed();
  assert.equal(failed.length, 1);
  assert.equal(failed[0].data.request, 'permanent');
  assert.equal(failed[0].attemptsMade, 3);
  const rejected = await dead.getWaiting();
  assert.deepEqual(rejected.map(job => job.id), [failed[0].id]);
  const receipts = fs.readdirSync(path.join(root, 'receipts')).map(name => {
    assert(name.endsWith('.json'));
    const receipt = JSON.parse(fs.readFileSync(path.join(root, 'receipts', name), 'utf8'));
    assert.equal(receipt.job_id + '.json', name);
    const job = ok.find(j => j.id === receipt.job_id);
    assert.deepEqual(receipt, job.returnvalue.receipt);
    return receipt.job_id;
  });
  for (const job of ok) {
    assert.equal(job.id, lab.keyOf(job.data));
    const retry = ['lost-ack', 'transient'].includes(job.data.request);
    assert.equal(job.attemptsMade, retry ? 2 : 1);
  }
  const workers = [...new Set(ok.map(j => j.returnvalue.worker))].sort();
  assert.deepEqual(workers, lab.profiles().map(p => p.worker));
  const report = lab.reconcile(requested, ok.map(j => j.id), failed.map(j => j.id), receipts);
  return {...report, workers, quarantine: rejected.length, transientRetries: 2};
}

async function run([mode, socket, root, binary], jobs) {
  const connection = lab.connection(socket);
  assert.equal(fs.realpathSync(root), root);
  assert(path.basename(root).startsWith('bm-queue-lab-'));
  assert(path.isAbsolute(binary) && path.basename(binary).startsWith('python'));
  assert.equal(jobs.length, 10);
  const requested = jobs.map(lab.keyOf);
  const queue = new Queue('bm-render-lab', {connection});
  const dead = new Queue('bm-review-lab', {connection});
  const workers = [];
  const events = [];
  const errors = [];
  const watch = item => item.on('error', () => errors.push('QUEUE'));
  watch(queue);
  watch(dead);
  try {
    if (mode === 'seed') {
      assert.equal(await queue.count(), 0);
      const submitted = {};
      for (const row of [...jobs, jobs[0], jobs[1]]) {
        submitted[lab.keyOf(row)] ??= Date.now();
        await lab.enqueue(queue, row);
      }
      return {waiting: await queue.getWaitingCount(), submitted};
    }
    if (mode === 'stall') {
      assert.equal(await queue.getWaitingCount(), jobs.length);
      const worker = new Worker(queue.name, async job => {
        assert.equal(job.data.request, 'interrupted');
        const now = Date.now();
        fs.writeSync(1, JSON.stringify({interrupted: true, event: {
          key: job.id, worker: 'w01', result: 'retry', reason: 'worker',
          start: now, rendered: now, processed: now, checked: now, finish: now
        }}));
        process.exit(71);
      }, {connection, lockDuration: 3000, stalledInterval: 1000});
      workers.push(worker);
      watch(worker);
      await waitFor(() => errors.length > 0);
      throw new Error('STALL');
    }
    if (mode === 'work') {
      assert.equal(await queue.getActiveCount(), 1);
      for (const {worker} of lab.profiles()) {
        const work = new Worker(queue.name, async job => {
          assert.equal(job.id, lab.keyOf(job.data));
          const start = Date.now();
          if (job.data.request === 'permanent' ||
              (job.data.request === 'transient' && job.attemptsMade === 0)) {
            const result = job.attemptsMade === 2 ? 'failed' : 'retry';
            events.push({key: job.id, worker, result, reason: 'worker',
                         start, rendered: start, processed: start, checked: start, finish: Date.now()});
            throw new Error('FIXTURE_FAILURE');
          }
          const {output, times} = await render(binary, root, worker, job.data);
          const lost = job.data.request === 'lost-ack' && job.attemptsMade === 0;
          events.push({key: job.id, worker, result: lost ? 'retry' : 'valid',
                       reason: lost ? 'network' : null, start, ...times, finish: Date.now()});
          if (lost) throw new Error('FIXTURE_AFTER_TRANSFER');
          return {worker, receipt: output};
        }, {connection, concurrency: 1, stalledInterval: 1000, maxStalledCount: 1});
        workers.push(work);
        watch(work);
      }
      await waitFor(async () => {
        assert.equal(errors.length, 0);
        const counts = await queue.getJobCounts('completed', 'failed');
        return counts.completed + counts.failed === requested.length;
      });
      for (const job of await queue.getFailed()) {
        await dead.add('quarantine', {request: job.data.request}, {jobId: job.id});
      }
    } else {
      assert.equal(mode, 'verify');
      for (const row of jobs) await lab.enqueue(queue, row);
      assert.equal(await queue.getWaitingCount(), 0);
      assert.equal(await queue.getActiveCount(), 0);
    }
    assert.equal(errors.length, 0);
    const report = await summary(queue, dead, root, requested);
    return mode === 'work' ? {report, events} : report;
  } finally {
    await Promise.all(workers.map(w => w.close()));
    await Promise.all([queue.close(), dead.close()]);
  }
}

async function main() {
  const data = fs.readFileSync(0, 'utf8');
  assert(Buffer.byteLength(data) <= 8192);
  const report = await run(process.argv.slice(2), JSON.parse(data));
  console.log(JSON.stringify(report));
}

main().catch(error => {
  const line = /rehearse\.cjs:(\d+)/.exec(error.stack)?.[1];
  console.error('FAIL [QUEUE]', line || '-');
  process.exitCode = 1;
});
