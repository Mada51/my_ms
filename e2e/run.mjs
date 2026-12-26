// 실제 Chromium으로 송출 → SFU → 시청 전 구간을 검증한다.
//
//   cargo build --release && node e2e/run.mjs [시나리오 ...]
//
// Playwright가 필요하다. 미디어는 UDP 중계기를 거치게 해서 손실과 대역폭 제한을 넣는다.
import { spawn } from 'node:child_process';
import { createSocket } from 'node:dgram';
import { generateKeyPairSync, sign } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createRequire } from 'node:module';
import assert from 'node:assert/strict';

const { chromium } = createRequire(import.meta.url)('playwright');
const BIN = process.env.MS_BIN ?? new URL('../target/release/my_ms', import.meta.url).pathname;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
// 여러 개를 동시에 돌려도 겹치지 않도록 프로세스마다 포트 30개(시나리오 10개분)를 쓴다.
let nextPort = 20000 + (process.pid % 400) * 30;

/** 클라이언트마다 별도 소켓으로 서버와 잇는 UDP 중계기. `net`을 바꾸면 즉시 적용된다. */
function relay(port, target, net) {
  const front = createSocket('udp4');
  const flows = new Map();
  // 단말이 망을 옮기거나 NAT 매핑이 바뀐 것처럼, 서버가 보는 클라이언트 주소를 모두 바꾼다.
  net.roam = () => { for (const f of flows.values()) f.back.close(); flows.clear(); };
  front.on('message', (msg, client) => {
    const key = `${client.address}:${client.port}`;
    let flow = flows.get(key);
    if (!flow) {
      flow = { back: createSocket('udp4'), busyUntil: 0 };
      flow.back.on('message', (data) => {
        const media = data[0] >= 128;
        if (media && Math.random() < (net.downLoss ?? 0)) return;
        const now = performance.now();
        // 드롭테일 큐가 있는 병목 링크.
        let wait = 0;
        if (net.downKbps) {
          const start = Math.max(flow.busyUntil, now);
          if (start - now > 250) return;
          flow.busyUntil = start + (data.length * 8) / net.downKbps;
          wait = flow.busyUntil - now;
        }
        const deliver = () => { try { front.send(data, client.port, client.address); } catch {} };
        wait > 1 ? setTimeout(deliver, wait) : deliver();
      });
      flows.set(key, flow);
    }
    if (msg[0] >= 128 && Math.random() < (net.upLoss ?? 0)) return;
    flow.back.send(msg, target, '127.0.0.1');
  });
  front.bind(port, '127.0.0.1');
  return () => { front.close(); for (const f of flows.values()) f.back.close(); };
}

async function withServer(args, net, body) {
  const [http, udp, proxy] = [nextPort++, nextPort++, nextPort++];
  const log = [];
  const server = spawn(BIN, ['--http-bind', `127.0.0.1:${http}`, '--udp-bind', `127.0.0.1:${udp}`,
    '--public-ip', '127.0.0.1', '--public-port', `${proxy}`, ...args], { env: { ...process.env, NO_COLOR: '1' } });
  for (const s of [server.stdout, server.stderr]) s.on('data', (d) => log.push(d));
  const stopRelay = relay(proxy, udp, net);
  const url = `http://localhost:${http}`;
  // 서버는 바로 뜨지만, 컨테이너로 실행하면 디스크가 바쁠 때 시작에만 몇 초가 걸릴 수 있다.
  const started = performance.now();
  while (!await fetch(`${url}/healthz`).then((r) => r.ok, () => false)) {
    const exited = server.exitCode ?? server.signalCode;
    if (exited !== null || performance.now() - started > 30_000) {
      server.kill('SIGTERM');
      stopRelay();
      const why = exited !== null ? `exited with ${exited}` : 'no answer in 30s';
      assert.fail(`server did not start: ${why}\n${Buffer.concat(log)}`);
    }
    await sleep(100);
  }
  const browser = await chromium.launch({
    args: ['--use-fake-device-for-media-stream', '--use-fake-ui-for-media-stream',
      '--autoplay-policy=no-user-gesture-required'],
  });
  try {
    await body({ url, browser, server });
  } catch (e) {
    console.error(Buffer.concat(log).toString());
    throw e;
  } finally {
    await browser.close();
    server.kill();
    stopRelay();
  }
}

/** 페이지 안에서 재사용할 최소 WHIP/WHEP 클라이언트. */
async function client(browser, url) {
  const page = await browser.newPage();
  await page.goto(url);
  await page.evaluate(() => {
    const negotiate = async (pc, path) => {
      await pc.setLocalDescription();
      const r = await fetch(path, { method: 'POST', headers: { 'Content-Type': 'application/sdp' }, body: pc.localDescription.sdp });
      if (!r.ok) throw new Error(`${r.status} ${await r.text()}`);
      await pc.setRemoteDescription({ type: 'answer', sdp: await r.text() });
      return pc;
    };
    window.publish = async (path, codec, encodings) => {
      const media = await navigator.mediaDevices.getUserMedia({ audio: true, video: { width: 1280, height: 720 } });
      const pc = window.pc = new RTCPeerConnection();
      pc.addTransceiver(media.getAudioTracks()[0], { direction: 'sendonly' });
      const video = pc.addTransceiver(media.getVideoTracks()[0], { direction: 'sendonly', sendEncodings: encodings });
      const codecs = RTCRtpSender.getCapabilities('video').codecs;
      video.setCodecPreferences([...codecs.filter((c) => c.mimeType === `video/${codec}`), ...codecs.filter((c) => c.mimeType === 'video/rtx')]);
      await negotiate(pc, path);
    };
    window.play = async (path) => {
      const pc = window.pc = new RTCPeerConnection();
      const video = document.createElement('video');
      Object.assign(video, { autoplay: true, muted: true, srcObject: new MediaStream() });
      document.body.append(video);
      pc.ontrack = (e) => video.srcObject.addTrack(e.track);
      pc.addTransceiver('audio', { direction: 'recvonly' });
      pc.addTransceiver('video', { direction: 'recvonly' });
      await negotiate(pc, path);
    };
    window.stats = async () => {
      const out = { state: window.pc.connectionState };
      for (const s of (await window.pc.getStats()).values()) {
        if (s.type === 'inbound-rtp') out[s.kind] = s;
        if (s.type === 'candidate-pair' && s.nominated) out.pair = s;
        if (s.type === 'transport') out.transport = s;
      }
      return out;
    };
  });
  return page;
}

const SIMULCAST = [
  { rid: 'q', scaleResolutionDownBy: 4, maxBitrate: 150_000 },
  { rid: 'h', scaleResolutionDownBy: 2, maxBitrate: 500_000 },
  { rid: 'f', maxBitrate: 1_500_000 },
];
const stats = (page) => page.evaluate(() => window.stats());
const metric = async (url, name) =>
  Number((await (await fetch(`${url}/metrics`)).text()).match(new RegExp(`^my_ms_${name} (\\d+)`, 'm'))[1]);

/** `frameWidth`가 조건을 만족할 때까지 기다리고 걸린 시간(초)을 돌려준다. */
async function until(page, what, test, seconds) {
  const start = Date.now();
  for (;;) {
    const s = await stats(page);
    if (test(s)) return ((Date.now() - start) / 1000).toFixed(1);
    if (process.env.MS_DEBUG && Date.now() - start > seconds * 1000 - 250) console.error(s);
    assert(Date.now() - start < seconds * 1000, `timed out: ${what} (width ${s.video?.frameWidth}, state ${s.state})`);
    await sleep(250);
  }
}

const scenarios = {};

for (const codec of ['VP8', 'H264', 'VP9', 'AV1']) {
  scenarios[codec.toLowerCase()] = () => withServer(['--allow-anonymous'], {}, async ({ url, browser }) => {
    const pub = await client(browser, url);
    await pub.evaluate(([c]) => window.publish('/whip/r/s', c), [codec]);
    await until(pub, 'publisher connected', (s) => s.state === 'connected', 10);
    const sub = await client(browser, url);
    await sub.evaluate(() => window.play('/whep/r/s'));
    const first = await until(sub, 'first frame', (s) => s.video?.framesDecoded > 0, 10);
    await sleep(5000);
    const s = await stats(sub);
    assert(s.video.framesDecoded > 50, `decoded only ${s.video.framesDecoded}`);
    assert(s.audio.packetsReceived > 100, 'audio flows');
    assert.equal(s.video.freezeCount, 0);
    console.log(`  첫 프레임 ${first}s, ${s.video.framesDecoded} 프레임, SRTP ${s.transport.srtpCipher}`);
  });
}

scenarios.simulcast = () => {
  // 퍼블리셔와 구독자가 같은 중계기를 쓰지만, 하향 제한은 흐름별이라 사실상 구독자만 받는다.
  const net = {};
  return withServer(['--allow-anonymous'], net, async ({ url, browser }) => {
    const pub = await client(browser, url);
    await pub.evaluate((e) => window.publish('/whip/r/s', 'VP8', e), SIMULCAST);
    await sleep(4000);
    const sub = await client(browser, url);
    await sub.evaluate(() => window.play('/whep/r/s'));
    const up = await until(sub, 'top layer', (s) => s.video?.frameWidth === 1280, 25);
    net.downKbps = 700;
    const down = await until(sub, 'drop below top layer', (s) => s.video?.frameWidth < 1280, 15);
    // 여유가 생겼는지 보려고 상위 레이어를 잠깐씩 시험하므로, 한 순간이 아니라 체류 비율로 판정한다.
    let below = 0;
    for (let i = 0; i < 40; i++) {
      below += (await stats(sub)).video.frameWidth < 1280;
      await sleep(250);
    }
    assert(below >= 32, `only ${below}/40 samples fit a 700 kbps limit`);
    net.downKbps = 0;
    const back = await until(sub, 'recover top layer', (s) => s.video?.frameWidth === 1280, 40);
    const s = await stats(sub);
    assert.equal(s.state, 'connected');
    const switches = await metric(url, 'layer_switches_total');
    console.log(`  상승 ${up}s, 700kbps 제한 후 하강 ${down}s(하위 레이어 체류 ${below * 2.5}%), 복귀 ${back}s, 전환 ${switches}회, 정지 ${s.video.totalFreezesDuration.toFixed(1)}s`);
  });
};

scenarios.loss = () => {
  const net = { upLoss: 0.05, downLoss: 0.05 };
  return withServer(['--allow-anonymous'], net, async ({ url, browser }) => {
    const pub = await client(browser, url);
    await pub.evaluate(() => window.publish('/whip/r/s', 'VP8'));
    await until(pub, 'publisher connected', (s) => s.state === 'connected', 10);
    const sub = await client(browser, url);
    await sub.evaluate(() => window.play('/whep/r/s'));
    await until(sub, 'first frame', (s) => s.video?.framesDecoded > 0, 10);
    const before = await stats(sub);
    await sleep(10_000);
    const after = await stats(sub);
    const fps = (after.video.framesDecoded - before.video.framesDecoded) / 10;
    const resent = await metric(url, 'retransmitted_packets_total');
    const asked = await metric(url, 'nack_requested_total');
    assert(asked > 0 && resent > 0, 'both directions recover loss');
    assert(fps > 12, `fps ${fps}`);
    console.log(`  양방향 5% 손실에서 ${fps}fps, 상향 NACK ${asked}, 하향 재전송 ${resent}, 정지 ${after.video.freezeCount}회`);
  });
};

scenarios.roam = () => {
  const net = {};
  return withServer(['--allow-anonymous'], net, async ({ url, browser }) => {
    const pub = await client(browser, url);
    await pub.evaluate(() => window.publish('/whip/r/s', 'VP8'));
    await until(pub, 'publisher connected', (s) => s.state === 'connected', 10);
    const sub = await client(browser, url);
    await sub.evaluate(() => window.play('/whep/r/s'));
    await until(sub, 'first frame', (s) => s.video?.framesDecoded > 30, 10);
    net.roam();
    await sleep(500);
    const { framesDecoded } = (await stats(sub)).video;
    // 서버는 기존 경로가 3초 조용해야 같은 우선순위의 새 경로로 옮긴다.
    const gap = await until(sub, 'media resumes', (s) => s.video.framesDecoded > framesDecoded + 30, 12);
    for (const page of [pub, sub]) assert.equal((await stats(page)).state, 'connected');
    console.log(`  주소가 바뀐 뒤 ${gap}s 만에 재생 재개`);
  });
};

scenarios.lifecycle = () => withServer(['--publish-token', 'secret', '--subscribe-token', 'secret'], {}, async ({ url, browser, server }) => {
  const denied = await fetch(`${url}/whip/r/s`, { method: 'POST', headers: { 'Content-Type': 'application/sdp' }, body: 'v=0' });
  assert.equal(denied.status, 401);
  assert.equal((await fetch(`${url}/api/rooms/demo/streams`)).status, 401);

  // 데모 페이지 자체로 송출하고 시청한다.
  const [a, b] = [await browser.newPage(), await browser.newPage()];
  const errors = [];
  for (const [page, name] of [[a, 'alice'], [b, 'bob']]) {
    page.on('pageerror', (e) => errors.push(e.message));
    await page.goto(`${url}/?room=demo&name=${name}`);
    await page.fill('#token', 'secret');
    await page.click('#join');
    await page.click('#camera');
  }
  for (const page of [a, b]) {
    await page.waitForFunction(() => {
      const v = [...document.querySelectorAll('video')];
      return v.length === 2 && v.every((e) => e.videoWidth > 0 && e.currentTime > 1);
    }, null, { timeout: 20_000 });
  }
  if (process.env.MS_SCREENSHOT) await a.screenshot({ path: process.env.MS_SCREENSHOT });
  assert.equal(await metric(url, 'publishers'), 2);
  await a.click('#stop');
  await b.waitForFunction(() => document.querySelectorAll('video').length === 1, null, { timeout: 5_000 });
  assert.equal(await metric(url, 'publishers'), 1);

  const exited = new Promise((r) => server.on('exit', r));
  server.kill('SIGTERM');
  assert.equal(await Promise.race([exited, sleep(5000).then(() => 'hung')]), 0);
  assert.deepEqual(errors, []);
  console.log('  인증, 데모 페이지 양방향 통화, 송출 중지 전파, 정상 종료 확인');
});

// 서버와 무관한 구현(Node)으로 발급한 토큰을 데모 페이지에서 쓴다. 각자 자기 이름으로만 송출할 수 있다.
scenarios.jwt = async () => {
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const encode = (value) => Buffer.from(JSON.stringify(value)).toString('base64url');
  const issue = (claims) => {
    const body = `${encode({ alg: 'ES256', typ: 'JWT' })}.${encode({ exp: Date.now() / 1000 + 300, ...claims })}`;
    return `${body}.${sign('sha256', body, { key: privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64url')}`;
  };
  const dir = mkdtempSync(join(tmpdir(), 'my_ms-'));
  const pem = join(dir, 'jwt.pem');
  writeFileSync(pem, publicKey.export({ type: 'spki', format: 'pem' }));
  try {
    await withServer(['--jwt-public-key-file', pem, '--jwt-audience', 'my_ms', '--admin-token', 'root'], {}, async ({ url, browser }) => {
      const token = (name) => issue({ aud: 'my_ms', sub: name, room: 'demo', publish: name, subscribe: '*' });
      const pages = [];
      for (const name of ['alice', 'bob']) {
        const page = await browser.newPage();
        await page.goto(`${url}/?room=demo&name=${name}`);
        await page.fill('#token', token(name));
        await page.click('#join');
        await page.click('#camera');
        pages.push(page);
      }
      for (const page of pages) {
        await page.waitForFunction(() => {
          const v = [...document.querySelectorAll('video')];
          return v.length === 2 && v.every((e) => e.videoWidth > 0 && e.currentTime > 1);
        }, null, { timeout: 20_000 });
      }
      const status = async (path, bearer) => (await fetch(`${url}${path}`, {
        method: 'POST', headers: { 'Content-Type': 'application/sdp', Authorization: `Bearer ${bearer}` }, body: 'v=0',
      })).status;
      assert.equal(await status('/whip/demo/bob', token('alice')), 403);
      assert.equal(await status('/whep/other/bob', token('alice')), 403);
      assert.equal(await status('/whip/demo/alice', issue({ aud: 'other', room: 'demo', publish: '*' })), 401);

      // bob을 내보내면 양쪽 화면에서 사라지고, 유효한 토큰으로도 돌아오지 못한다.
      const removed = await fetch(`${url}/admin/rooms/demo/users/bob`, { method: 'DELETE', headers: { Authorization: 'Bearer root' } });
      assert.deepEqual(await removed.json(), { closed: 2 });
      await pages[0].waitForFunction(() => document.querySelectorAll('video').length === 1, null, { timeout: 5_000 });
      assert.equal(await metric(url, 'publishers'), 1);
      assert.equal(await status('/whip/demo/bob', token('bob')), 403);
      console.log('  Node가 발급한 ES256 토큰으로 양방향 통화, 다른 스트림·방·대상 거절, 강제 퇴장 확인');
    });
  } finally {
    rmSync(dir, { recursive: true });
  }
};

const names = process.argv.slice(2).length ? process.argv.slice(2) : Object.keys(scenarios);
let failed = 0;
for (const name of names) {
  try {
    console.log(name);
    await scenarios[name]();
  } catch (e) {
    failed++;
    console.error(`  실패: ${e.message}`);
  }
}
process.exit(failed ? 1 : 0);
