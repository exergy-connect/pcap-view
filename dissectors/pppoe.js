// RFC 2516 PPPoE: Discovery (EtherType 0x8863) and Session (0x8864) stages.
import {dissectIpInIp} from './ip-in-ip.js';

const hex = bytes => Array.from(bytes, b => b.toString(16).padStart(2, '0')).join(':');
const hex16 = n => `0x${n.toString(16).padStart(4, '0')}`;
const decoder = new TextDecoder();

const discoveryCodes = {0x09: 'PADI', 0x07: 'PADO', 0x19: 'PADR', 0x65: 'PADS', 0xa7: 'PADT'};
// RFC 2516 tags, plus RFC 4638 PPP-Max-Payload.
const tagNames = {
  0x0000: 'End-Of-List', 0x0101: 'Service-Name', 0x0102: 'AC-Name', 0x0103: 'Host-Uniq',
  0x0104: 'AC-Cookie', 0x0105: 'Vendor-Specific', 0x0110: 'Relay-Session-Id', 0x0120: 'PPP-Max-Payload',
  0x0201: 'Service-Name-Error', 0x0202: 'AC-System-Error', 0x0203: 'Generic-Error',
};
const textTags = new Set([0x0101, 0x0102, 0x0201, 0x0202, 0x0203]);

const pppProtocols = {
  0x0021: 'IPv4', 0x0057: 'IPv6', 0xc021: 'LCP', 0x8021: 'IPCP', 0x8057: 'IPv6CP', 0xc023: 'PAP', 0xc223: 'CHAP',
};
// RFC 1661 control packet codes; IPCP/IPv6CP use codes 1-7.
const controlCodes = {
  1: 'Configure-Request', 2: 'Configure-Ack', 3: 'Configure-Nak', 4: 'Configure-Reject',
  5: 'Terminate-Request', 6: 'Terminate-Ack', 7: 'Code-Reject', 8: 'Protocol-Reject',
  9: 'Echo-Request', 10: 'Echo-Reply', 11: 'Discard-Request',
};
const authCodes = {
  PAP: {1: 'Authenticate-Request', 2: 'Authenticate-Ack', 3: 'Authenticate-Nak'},
  CHAP: {1: 'Challenge', 2: 'Response', 3: 'Success', 4: 'Failure'},
};
const optionNames = {
  LCP: {1: 'MRU', 3: 'Authentication-Protocol', 4: 'Quality-Protocol', 5: 'Magic-Number',
    7: 'Protocol-Field-Compression', 8: 'Address-and-Control-Field-Compression'},
  IPCP: {2: 'IP-Compression-Protocol', 3: 'IP-Address', 129: 'Primary-DNS', 131: 'Secondary-DNS'},
  IPv6CP: {1: 'Interface-Identifier'},
};

function header(bytes, protocol) {
  const result = {protocol};
  if (bytes.length < 6) return {result, error: 'Truncated PPPoE header'};
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  Object.assign(result, {version: bytes[0] >> 4, type: bytes[0] & 15, code: bytes[1],
    sessionId: view.getUint16(2), length: view.getUint16(4)});
  if (result.version !== 1 || result.type !== 1) return {result, error: `Unsupported PPPoE version ${result.version} type ${result.type}`};
  if (6 + result.length > bytes.length) return {result, error: 'Truncated PPPoE payload'};
  // Ethernet padding past the declared length is ignored.
  return {result, view, end: 6 + result.length};
}

export function dissectPppoeDiscovery(bytes) {
  const {result, view, end, error} = header(bytes, 'PPPoED');
  result.tags = [];
  const fail = error => ({...result, info: error, error});
  if (error) return fail(error);
  result.codeName = discoveryCodes[result.code] ?? `Unknown code 0x${result.code.toString(16).padStart(2, '0')}`;
  for (let offset = 6; offset < end;) {
    if (offset + 4 > end) return fail('Truncated PPPoE tag header');
    const type = view.getUint16(offset), length = view.getUint16(offset + 2);
    const name = tagNames[type] ?? `Unknown tag ${hex16(type)}`;
    if (offset + 4 + length > end) return fail(`Truncated PPPoE ${name} tag`);
    const value = bytes.subarray(offset + 4, offset + 4 + length), tag = {type, name, length};
    if (textTags.has(type)) tag.value = decoder.decode(value);
    else if (type === 0x0120 && length === 2) tag.value = view.getUint16(offset + 4);
    else {
      tag.value = hex(value);
      if (type === 0x0105 && length >= 4) tag.vendorId = view.getUint32(offset + 4);
    }
    result.tags.push(tag);
    offset += 4 + length;
    if (type === 0) break;
  }
  const tag = type => result.tags.find(t => t.type === type)?.value;
  const parts = [result.codeName];
  if (result.sessionId) parts.push(`Session ${hex16(result.sessionId)}`);
  const ac = tag(0x0102), service = tag(0x0101), failure = tag(0x0201) ?? tag(0x0202) ?? tag(0x0203);
  if (ac !== undefined) parts.push(`AC-Name "${ac}"`);
  if (service !== undefined) parts.push(service ? `Service-Name "${service}"` : 'any service');
  if (failure !== undefined) parts.push(`error "${failure}"`);
  return {...result, info: parts.join(' ')};
}

function dissectControl(bytes, name) {
  const fail = error => ({error});
  if (bytes.length < 4) return fail(`Truncated ${name} header`);
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const code = bytes[0], identifier = bytes[1], length = view.getUint16(2);
  const codes = authCodes[name] ?? controlCodes;
  const control = {code, codeName: codes[code] ?? `Unknown code ${code}`, identifier, length};
  if (length < 4 || length > bytes.length) return fail(`Invalid ${name} length ${length}`);
  // Authentication bodies carry credentials and challenges; only headers are decoded.
  if (authCodes[name]) return control;
  if (code >= 1 && code <= 4) {
    control.options = [];
    for (let offset = 4; offset < length;) {
      if (offset + 2 > length) return fail(`Truncated ${name} option header`);
      const type = bytes[offset], optionLength = bytes[offset + 1];
      if (optionLength < 2 || offset + optionLength > length) return fail(`Invalid ${name} option ${type} length ${optionLength}`);
      const data = bytes.subarray(offset + 2, offset + optionLength), at = offset + 2;
      const option = {type, name: optionNames[name]?.[type] ?? `Unknown option ${type}`, length: optionLength};
      if (name === 'LCP' && type === 1 && data.length === 2) option.value = view.getUint16(at);
      else if (name === 'LCP' && type === 3 && data.length >= 2) {
        option.value = view.getUint16(at);
        option.protocolName = pppProtocols[option.value] ?? hex16(option.value);
      } else if (name === 'LCP' && type === 5 && data.length === 4) option.value = view.getUint32(at);
      else if (name === 'IPCP' && [3, 129, 131].includes(type) && data.length === 4) option.value = Array.from(data).join('.');
      else option.value = hex(data);
      control.options.push(option);
      offset += optionLength;
    }
  } else if ((code === 9 || code === 10 || code === 11) && length >= 8) {
    control.magicNumber = view.getUint32(4);
  }
  return control;
}

export function summarizePppoeSession({sessionId, pppProtocolName, control, inner}) {
  const prefix = `Session ${hex16(sessionId)} ${pppProtocolName}`;
  if (inner) return `${prefix}; ${inner.protocol} ${inner.sourceNames?.[0] || inner.source} → ${inner.destinationNames?.[0] || inner.destination}; ${inner.info}`;
  if (control) return `${prefix} ${control.codeName} id=${control.identifier}${control.options?.length ? ` [${control.options.map(o => o.name).join(', ')}]` : ''}`;
  return prefix;
}

export function dissectPppoeSession(bytes, packet = {}, context = {sessions: new Map()}, helpers) {
  const {result, view, end, error} = header(bytes, 'PPPoES');
  const fail = error => ({...result, info: error, error});
  if (error) return fail(error);
  if (result.code !== 0) return fail(`Invalid PPPoE session code 0x${result.code.toString(16).padStart(2, '0')}`);
  if (end < 8) return fail('Truncated PPP protocol field');
  result.pppProtocol = view.getUint16(6);
  result.pppProtocolName = pppProtocols[result.pppProtocol] ?? `PPP protocol ${hex16(result.pppProtocol)}`;
  const payload = bytes.subarray(8, end);
  if (result.pppProtocol === 0x0021 || result.pppProtocol === 0x0057) {
    const key = `${packet.source}|${packet.destination}|${result.sessionId}`;
    let session = context.sessions.get(key);
    if (!session) {session = {flows: new Map()}; context.sessions.set(key, session);}
    const decoded = dissectIpInIp(payload, {protocol: result.pppProtocol === 0x0021 ? 'IPv4-in-IP' : 'IPv6-in-IP'}, session, helpers);
    if (decoded.error) return fail(decoded.error);
    result.inner = decoded.inner;
  } else if (pppProtocols[result.pppProtocol]) {
    const control = dissectControl(payload, result.pppProtocolName);
    if (control.error) return fail(control.error);
    result.control = control;
  } else {
    result.rawPayload = hex(payload);
  }
  return {...result, info: summarizePppoeSession(result)};
}

export default {
  name: 'pppoe',
  matches: packet => packet.protocol === 'PPPoED' || packet.protocol === 'PPPoES',
  createContext: () => ({sessions: new Map()}),
  dissect: (bytes, packet, context, helpers) => packet.protocol === 'PPPoED'
    ? dissectPppoeDiscovery(bytes) : dissectPppoeSession(bytes, packet, context, helpers),
};
