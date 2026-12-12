import {test} from 'node:test';
import assert from 'node:assert/strict';
import {decode} from '../decode.js';
import {applyDissectors, loadDissectors} from '../dissectors.js';
import {dissectRadius} from '../dissectors/radius.js';
import {parsePcapng} from '../parser.js';
import {fixture} from './fixtures.js';

const text = s => [...new TextEncoder().encode(s)];
const u32 = n => [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255];
function radius(code, identifier, attrs, padding = 0) {
  const body = attrs.flatMap(([type, value]) => [type, value.length + 2, ...value]);
  const bytes = new Uint8Array(20 + body.length + padding), view = new DataView(bytes.buffer);
  bytes[0] = code; bytes[1] = identifier; view.setUint16(2, 20 + body.length);
  bytes.fill(0xaa, 4, 20); bytes.set(body, 20); return bytes;
}
function udp(payload, sport = 50000, dport = 1812) {
  const bytes = new Uint8Array(14 + 20 + 8 + payload.length), view = new DataView(bytes.buffer);
  view.setUint16(12, 0x0800); bytes[14] = 0x45; view.setUint16(16, 28 + payload.length); bytes[23] = 17;
  bytes.set([192, 0, 2, 1, 192, 0, 2, 2], 26);
  view.setUint16(34, sport); view.setUint16(36, dport); view.setUint16(38, 8 + payload.length);
  bytes.set(payload, 42); return bytes;
}
function dissect(bytes, names = 'all') {
  const packet = decode(bytes, 1);
  applyDissectors(packet, packet.payload, loadDissectors(names)); return packet;
}
function capture(packet) {
  const size = 32 + Math.ceil(packet.length / 4) * 4;
  const out = new Uint8Array(48 + size), view = new DataView(out.buffer);
  out.set(new Uint8Array(fixture().slice(0, 48)));
  view.setUint32(48, 6, true); view.setUint32(52, size, true);
  view.setUint32(68, packet.length, true); view.setUint32(72, packet.length, true);
  out.set(packet, 76); view.setUint32(out.length - 4, size, true); return out.buffer;
}

const accessRequest = () => radius(1, 7, [[1, text('alice')], [2, Array(16).fill(0x55)], [4, [192, 0, 2, 1]],
  [6, u32(2)], [61, u32(15)], [26, [0, 0, 0x0d, 0xe9, 1, 3, 9]], [80, Array(16).fill(1)]], 3);

test('RADIUS decodes header and typed attributes and hides passwords', () => {
  const result = dissectRadius(accessRequest());
  assert.equal(result.error, undefined);
  assert.equal(result.codeName, 'Access-Request');
  assert.equal(result.identifier, 7);
  assert.equal(result.authenticator, Array(16).fill('aa').join(':'));
  assert.deepEqual(result.attributes.slice(0, 5), [
    {type: 1, name: 'User-Name', length: 7, value: 'alice'},
    {type: 2, name: 'User-Password', length: 18},
    {type: 4, name: 'NAS-IP-Address', length: 6, value: '192.0.2.1'},
    {type: 6, name: 'Service-Type', length: 6, value: 2, valueName: 'Framed'},
    {type: 61, name: 'NAS-Port-Type', length: 6, value: 15, valueName: 'Ethernet'},
  ]);
  assert.equal(result.attributes[5].vendorId, 3561);
  assert.equal(result.attributes[5].value, '00:00:0d:e9:01:03:09');
  assert.equal(result.info, 'Access-Request id=7 User-Name "alice"');
  const accept = dissectRadius(radius(2, 7, [[8, [100, 64, 0, 9]], [18, text('welcome')],
    [97, [0, 64, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1]], [95, [0x20, 0x01, 0x0d, 0xb8, ...Array(11).fill(0), 1]], [250, [1, 2]]]));
  assert.equal(accept.info, 'Access-Accept id=7 Framed-IP 100.64.0.9 "welcome"');
  assert.equal(accept.attributes[2].value, '2001:db8:0:1:0:0:0:0/64');
  assert.equal(accept.attributes[3].value, '2001:db8:0:0:0:0:0:1');
  assert.equal(accept.attributes[4].name, 'Unknown attribute 250');
  assert.equal(accept.attributes[4].value, '01:02');
  assert.equal(dissectRadius(radius(4, 1, [[40, u32(3)], [1, text('bob')]])).info, 'Accounting-Request id=1 Interim-Update User-Name "bob"');
  assert.equal(dissectRadius(radius(43, 2, [])).codeName, 'CoA-Request');
  assert.equal(dissectRadius(radius(99, 2, [])).codeName, 'Unknown code 99');
});

test('RADIUS reports truncation and invalid lengths', () => {
  const bytes = accessRequest();
  for (let n = 0; n < 20; n++) assert.match(dissectRadius(bytes.subarray(0, n)).error, /Truncated RADIUS header/);
  assert.match(dissectRadius(bytes.subarray(0, 30)).error, /Truncated RADIUS packet/);
  const bad = radius(1, 1, []); bad[3] = 19;
  assert.match(dissectRadius(bad).error, /Invalid RADIUS length 19/);
  assert.match(dissectRadius(radius(1, 1, [[1, []]]).map((b, i) => i === 21 ? 1 : b)).error, /Invalid RADIUS User-Name attribute length 1/);
  const header = radius(1, 1, [[1, [0]]]); header[3] = 21;
  assert.match(dissectRadius(header).error, /Truncated RADIUS attribute header/);
});

test('RADIUS is selected on authentication, accounting and CoA ports in either direction', () => {
  for (const [sport, dport] of [[50000, 1812], [1812, 50000], [50000, 1813], [50000, 1645], [50000, 1646], [3799, 50000]]) {
    const packet = dissect(udp(accessRequest(), sport, dport));
    assert.equal(packet.protocol, 'RADIUS');
    assert.equal(packet.application.dissector, 'radius');
    assert.equal(packet.source, '192.0.2.1');
  }
  assert.equal(dissect(udp(accessRequest(), 50000, 9999)).application?.dissector, 'udp');
});

test('capture parsing enables RADIUS by default and respects dissector selection', () => {
  const input = capture(udp(accessRequest()));
  assert.equal(parsePcapng(input).packets[0].info, 'Access-Request id=7 User-Name "alice"');
  assert.equal(parsePcapng(input, {dissectors: ['radius']}).packets[0].application.codeName, 'Access-Request');
  assert.equal(parsePcapng(input, {dissectors: []}).packets[0].application, undefined);
});
