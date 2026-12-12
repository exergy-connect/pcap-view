import {test} from 'node:test';
import assert from 'node:assert/strict';
import {decode} from '../decode.js';
import {applyDissectors, loadDissectors} from '../dissectors.js';
import {dissectPppoeDiscovery, dissectPppoeSession} from '../dissectors/pppoe.js';
import {parsePcapng} from '../parser.js';
import {fixture} from './fixtures.js';

const text = s => new TextEncoder().encode(s);
function pppoe(code, sessionId, body, padding = 0) {
  const bytes = new Uint8Array(6 + body.length + padding), view = new DataView(bytes.buffer);
  bytes[0] = 0x11; bytes[1] = code; view.setUint16(2, sessionId); view.setUint16(4, body.length);
  bytes.set(body, 6); return bytes;
}
function tags(...entries) {
  const parts = entries.map(([type, value]) => {
    const bytes = new Uint8Array(4 + value.length), view = new DataView(bytes.buffer);
    view.setUint16(0, type); view.setUint16(2, value.length); bytes.set(value, 4); return bytes;
  });
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let offset = 0; for (const part of parts) {out.set(part, offset); offset += part.length;}
  return out;
}
function ppp(protocol, payload) {
  const bytes = new Uint8Array(2 + payload.length);
  new DataView(bytes.buffer).setUint16(0, protocol); bytes.set(payload, 2); return bytes;
}
function control(code, identifier, body = []) {
  const bytes = new Uint8Array([code, identifier, 0, 4 + body.length, ...body]); return bytes;
}
function ip(ipv6 = false, payloadText = 'GET /pppoe HTTP/1.1\r\n\r\n', sequence = 0) {
  const payload = text(payloadText), header = ipv6 ? 40 : 20;
  const bytes = new Uint8Array(header + 20 + payload.length), view = new DataView(bytes.buffer);
  bytes[0] = ipv6 ? 0x60 : 0x45;
  view.setUint16(ipv6 ? 4 : 2, ipv6 ? bytes.length - 40 : bytes.length);
  bytes[ipv6 ? 6 : 9] = 6;
  if (!ipv6) bytes.set([192, 0, 2, 1, 192, 0, 2, 2], 12);
  view.setUint16(header, 50000); view.setUint16(header + 2, 80);
  view.setUint32(header + 4, sequence); bytes[header + 12] = 0x50; bytes[header + 13] = 16;
  bytes.set(payload, header + 20); return bytes;
}
function frame(ether, payload, link = 1, vlan = false) {
  const header = link === 113 ? 16 : link === 276 ? 20 : vlan ? 18 : 14;
  const bytes = new Uint8Array(header + payload.length), view = new DataView(bytes.buffer);
  if (link === 1) {
    bytes.set([255, 255, 255, 255, 255, 255, 0, 17, 34, 51, 68, 85]);
    if (vlan) {view.setUint16(12, 0x8100); view.setUint16(14, 100);}
  }
  view.setUint16(link === 276 ? 0 : header - 2, ether);
  bytes.set(payload, header); return bytes;
}
function dissect(bytes, link = 1, names = 'all', contexts = new Map()) {
  const packet = decode(bytes, link);
  applyDissectors(packet, packet.payload, loadDissectors(names), contexts); return packet;
}
function capture(packet) {
  const size = 32 + Math.ceil(packet.length / 4) * 4;
  const bytes = new Uint8Array(48 + size), view = new DataView(bytes.buffer);
  bytes.set(new Uint8Array(fixture().slice(0, 48)));
  view.setUint32(48, 6, true); view.setUint32(52, size, true);
  view.setUint32(68, packet.length, true); view.setUint32(72, packet.length, true);
  bytes.set(packet, 76); view.setUint32(bytes.length - 4, size, true); return bytes.buffer;
}

const padi = () => pppoe(0x09, 0, tags([0x0101, []], [0x0103, [1, 2, 3, 4]], [0x0120, [5, 0xd4]]), 10);

test('PPPoE Discovery decodes codes and tags across supported links', () => {
  for (const [link, vlan] of [[1, false], [1, true], [113, false], [276, false]]) {
    const packet = dissect(frame(0x8863, padi(), link, vlan), link);
    assert.equal(packet.protocol, 'PPPoED');
    assert.equal(packet.application.dissector, 'pppoe');
    assert.equal(packet.application.codeName, 'PADI');
    assert.deepEqual(packet.application.tags, [
      {type: 0x0101, name: 'Service-Name', length: 0, value: ''},
      {type: 0x0103, name: 'Host-Uniq', length: 4, value: '01:02:03:04'},
      {type: 0x0120, name: 'PPP-Max-Payload', length: 2, value: 1492},
    ]);
    assert.equal(packet.info, 'PADI any service');
    if (link === 1) assert.equal(packet.source, '00:11:22:33:44:55');
  }
  const pado = dissectPppoeDiscovery(pppoe(0x07, 0, tags([0x0102, text('bras1')], [0x0101, text('isp')],
    [0x0105, [0, 0, 0x0d, 0xe9, 7]], [0x0000, []], [0x0104, [9]])));
  assert.equal(pado.info, 'PADO AC-Name "bras1" Service-Name "isp"');
  assert.equal(pado.tags[2].vendorId, 3561);
  assert.equal(pado.tags.length, 4, 'tags after End-Of-List are ignored');
  assert.equal(dissectPppoeDiscovery(pppoe(0x65, 0x1234, tags([0x0101, text('isp')]))).info, 'PADS Session 0x1234 Service-Name "isp"');
  assert.equal(dissectPppoeDiscovery(pppoe(0xa7, 1, tags([0x0203, text('bye')]))).info, 'PADT Session 0x0001 error "bye"');
  assert.equal(dissectPppoeDiscovery(pppoe(0x42, 0, [])).codeName, 'Unknown code 0x42');
});

test('PPPoE Discovery reports truncation and unsupported versions', () => {
  const bytes = padi();
  for (let n = 0; n < 6; n++) assert.match(dissect(frame(0x8863, bytes.subarray(0, n))).application.error, /Truncated PPPoE header/);
  assert.match(dissectPppoeDiscovery(bytes.subarray(0, 8)).error, /Truncated PPPoE payload/);
  const bad = padi(); bad[0] = 0x21;
  assert.match(dissectPppoeDiscovery(bad).error, /Unsupported PPPoE version 2 type 1/);
  assert.match(dissectPppoeDiscovery(pppoe(9, 0, [1, 1, 0])).error, /Truncated PPPoE tag header/);
  assert.match(dissectPppoeDiscovery(pppoe(9, 0, [1, 2, 0, 5, 1])).error, /Truncated PPPoE AC-Name tag/);
});

test('PPPoE Session decodes inner IPv4/IPv6 with application dissectors', () => {
  for (const ipv6 of [false, true]) for (const [link, vlan] of [[1, false], [1, true], [113, false], [276, false]]) {
    const packet = dissect(frame(0x8864, pppoe(0, 0x0007, ppp(ipv6 ? 0x0057 : 0x0021, ip(ipv6)), 4), link, vlan), link);
    assert.equal(packet.application.dissector, 'pppoe');
    assert.equal(packet.application.sessionId, 7);
    assert.equal(packet.application.pppProtocolName, ipv6 ? 'IPv6' : 'IPv4');
    assert.equal(packet.application.inner.protocol, 'HTTP');
    assert.equal(packet.application.inner.application.messages[0].target, '/pppoe');
    assert.equal(packet.application.inner.payload, undefined);
    if (link === 1) assert.equal(packet.source, '00:11:22:33:44:55');
  }
  assert.match(dissectPppoeSession(pppoe(0, 1, ppp(0x0021, new Uint8Array([0x45])))).error, /Truncated encapsulated IPv4/);
});

test('PPPoE Session decodes LCP, IPCP, IPv6CP and authentication headers', () => {
  const lcp = dissectPppoeSession(pppoe(0, 1, ppp(0xc021, control(1, 3,
    [1, 4, 5, 0xd4, 3, 4, 0xc0, 0x23, 5, 6, 0xde, 0xad, 0xbe, 0xef, 7, 2]))));
  assert.equal(lcp.control.codeName, 'Configure-Request');
  assert.deepEqual(lcp.control.options.map(o => [o.name, o.value]), [
    ['MRU', 1492], ['Authentication-Protocol', 0xc023], ['Magic-Number', 0xdeadbeef], ['Protocol-Field-Compression', ''],
  ]);
  assert.equal(lcp.control.options[1].protocolName, 'PAP');
  assert.equal(lcp.info, 'Session 0x0001 LCP Configure-Request id=3 [MRU, Authentication-Protocol, Magic-Number, Protocol-Field-Compression]');
  const echo = dissectPppoeSession(pppoe(0, 1, ppp(0xc021, control(9, 4, [0, 0, 0, 42]))));
  assert.equal(echo.control.magicNumber, 42);
  assert.equal(echo.info, 'Session 0x0001 LCP Echo-Request id=4');
  const ipcp = dissectPppoeSession(pppoe(0, 1, ppp(0x8021, control(2, 1, [3, 6, 198, 51, 100, 7, 129, 6, 8, 8, 8, 8]))));
  assert.deepEqual(ipcp.control.options.map(o => [o.name, o.value]), [['IP-Address', '198.51.100.7'], ['Primary-DNS', '8.8.8.8']]);
  const ipv6cp = dissectPppoeSession(pppoe(0, 1, ppp(0x8057, control(1, 1, [1, 10, 0, 0, 0, 0, 0, 0, 0, 1]))));
  assert.equal(ipv6cp.control.options[0].value, '00:00:00:00:00:00:00:01');
  const pap = dissectPppoeSession(pppoe(0, 1, ppp(0xc023, control(1, 9, [4, 117, 115, 101, 114, 2, 112, 119]))));
  assert.deepEqual(pap.control, {code: 1, codeName: 'Authenticate-Request', identifier: 9, length: 12});
  assert.equal(dissectPppoeSession(pppoe(0, 1, ppp(0xc223, control(3, 2)))).control.codeName, 'Success');
  assert.equal(dissectPppoeSession(pppoe(0, 1, ppp(0x002b, [1, 2]))).rawPayload, '01:02');
});

test('PPPoE Session reports invalid codes, truncation and bad control lengths', () => {
  assert.match(dissectPppoeSession(pppoe(9, 1, ppp(0xc021, control(9, 1)))).error, /Invalid PPPoE session code 0x09/);
  assert.match(dissectPppoeSession(pppoe(0, 1, [0xc0])).error, /Truncated PPP protocol field/);
  assert.match(dissectPppoeSession(pppoe(0, 1, ppp(0xc021, [1, 1]))).error, /Truncated LCP header/);
  assert.match(dissectPppoeSession(pppoe(0, 1, ppp(0xc021, [1, 1, 0, 40]))).error, /Invalid LCP length 40/);
  assert.match(dissectPppoeSession(pppoe(0, 1, ppp(0xc021, control(1, 1, [1, 9, 0])))).error, /Invalid LCP option 1 length 9/);
  assert.match(dissect(frame(0x8864, new Uint8Array())).application.error, /Truncated PPPoE header/);
});

test('capture parsing enables PPPoE by default and respects dissector selection', () => {
  const discovery = capture(frame(0x8863, padi()));
  assert.equal(parsePcapng(discovery).packets[0].info, 'PADI any service');
  assert.equal(parsePcapng(discovery, {dissectors: []}).packets[0].info, 'PPPoE Discovery');
  const session = capture(frame(0x8864, pppoe(0, 7, ppp(0x0021, ip()))));
  const {packets, streams} = parsePcapng(session);
  assert.equal(streams.length, 0);
  assert.match(packets[0].info, /^Session 0x0007 IPv4; HTTP 192\.0\.2\.1 → 192\.0\.2\.2/);
  assert.equal(parsePcapng(session, {dissectors: ['pppoe']}).packets[0].application.inner.protocol, 'TCP');
  assert.equal(parsePcapng(session, {dissectors: []}).packets[0].application, undefined);
});

test('PPPoE buffers inner TCP continuations separately for each session', () => {
  const contexts = new Map(), first = 'GET /split HTTP/1.1\r\nHost: example';
  const run = (session, body, sequence = 0) => dissect(frame(0x8864, pppoe(0, session, ppp(0x0021, ip(false, body, sequence)))), 1, 'all', contexts);
  assert.equal(run(1, first).application.inner.application.pendingBytes, first.length);
  assert.equal(run(2, '\r\n\r\n', first.length).application.inner.protocol, 'TCP');
  assert.equal(run(1, '\r\n\r\n', first.length).application.inner.application.messages[0].target, '/split');
});
