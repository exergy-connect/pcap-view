// RADIUS authentication, accounting and dynamic authorization (RFC 2865, 2866, 5176).
const hex = bytes => Array.from(bytes, b => b.toString(16).padStart(2, '0')).join(':');
const decoder = new TextDecoder();
export const radiusPorts = [1812, 1813, 1645, 1646, 3799];

const codes = {
  1: 'Access-Request', 2: 'Access-Accept', 3: 'Access-Reject', 4: 'Accounting-Request', 5: 'Accounting-Response',
  11: 'Access-Challenge', 12: 'Status-Server', 13: 'Status-Client',
  40: 'Disconnect-Request', 41: 'Disconnect-ACK', 42: 'Disconnect-NAK', 43: 'CoA-Request', 44: 'CoA-ACK', 45: 'CoA-NAK',
};
// [name, format]; formats: text, integer, ipv4, ipv6, ipv6prefix, hidden, octets.
const attributes = {
  1: ['User-Name', 'text'], 2: ['User-Password', 'hidden'], 3: ['CHAP-Password', 'hidden'], 4: ['NAS-IP-Address', 'ipv4'],
  5: ['NAS-Port', 'integer'], 6: ['Service-Type', 'integer'], 7: ['Framed-Protocol', 'integer'], 8: ['Framed-IP-Address', 'ipv4'],
  9: ['Framed-IP-Netmask', 'ipv4'], 11: ['Filter-Id', 'text'], 12: ['Framed-MTU', 'integer'], 14: ['Login-IP-Host', 'ipv4'],
  18: ['Reply-Message', 'text'], 24: ['State', 'octets'], 25: ['Class', 'octets'], 26: ['Vendor-Specific', 'octets'],
  27: ['Session-Timeout', 'integer'], 28: ['Idle-Timeout', 'integer'], 29: ['Termination-Action', 'integer'],
  30: ['Called-Station-Id', 'text'], 31: ['Calling-Station-Id', 'text'], 32: ['NAS-Identifier', 'text'],
  33: ['Proxy-State', 'octets'], 40: ['Acct-Status-Type', 'integer'], 41: ['Acct-Delay-Time', 'integer'],
  42: ['Acct-Input-Octets', 'integer'], 43: ['Acct-Output-Octets', 'integer'], 44: ['Acct-Session-Id', 'text'],
  45: ['Acct-Authentic', 'integer'], 46: ['Acct-Session-Time', 'integer'], 47: ['Acct-Input-Packets', 'integer'],
  48: ['Acct-Output-Packets', 'integer'], 49: ['Acct-Terminate-Cause', 'integer'], 50: ['Acct-Multi-Session-Id', 'text'],
  52: ['Acct-Input-Gigawords', 'integer'], 53: ['Acct-Output-Gigawords', 'integer'], 55: ['Event-Timestamp', 'integer'],
  60: ['CHAP-Challenge', 'octets'], 61: ['NAS-Port-Type', 'integer'], 69: ['Tunnel-Password', 'hidden'],
  77: ['Connect-Info', 'text'], 79: ['EAP-Message', 'octets'], 80: ['Message-Authenticator', 'octets'],
  85: ['Acct-Interim-Interval', 'integer'], 87: ['NAS-Port-Id', 'text'], 95: ['NAS-IPv6-Address', 'ipv6'],
  96: ['Framed-Interface-Id', 'octets'], 97: ['Framed-IPv6-Prefix', 'ipv6prefix'], 101: ['Error-Cause', 'integer'],
  123: ['Delegated-IPv6-Prefix', 'ipv6prefix'], 168: ['Framed-IPv6-Address', 'ipv6'],
};
const enums = {
  6: {1: 'Login', 2: 'Framed', 3: 'Callback-Login', 4: 'Callback-Framed', 5: 'Outbound', 6: 'Administrative',
    7: 'NAS-Prompt', 8: 'Authenticate-Only', 10: 'Call-Check'},
  7: {1: 'PPP', 2: 'SLIP'},
  40: {1: 'Start', 2: 'Stop', 3: 'Interim-Update', 7: 'Accounting-On', 8: 'Accounting-Off'},
  45: {1: 'RADIUS', 2: 'Local', 3: 'Remote'},
  49: {1: 'User-Request', 2: 'Lost-Carrier', 3: 'Lost-Service', 4: 'Idle-Timeout', 5: 'Session-Timeout',
    6: 'Admin-Reset', 7: 'Admin-Reboot', 8: 'Port-Error', 9: 'NAS-Error', 10: 'NAS-Request', 11: 'NAS-Reboot'},
  61: {0: 'Async', 1: 'Sync', 2: 'ISDN-Sync', 5: 'Virtual', 15: 'Ethernet', 19: 'Wireless-802.11'},
};

const ipv6 = bytes => {
  const full = new Uint8Array(16); full.set(bytes.subarray(0, 16));
  const view = new DataView(full.buffer);
  return Array.from({length: 8}, (_, i) => view.getUint16(i * 2).toString(16)).join(':');
};

export function dissectRadius(bytes) {
  const result = {protocol: 'RADIUS', attributes: []};
  const fail = error => ({...result, info: error, error});
  if (bytes.length < 20) return fail('Truncated RADIUS header');
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  Object.assign(result, {code: bytes[0], codeName: codes[bytes[0]] ?? `Unknown code ${bytes[0]}`,
    identifier: bytes[1], length: view.getUint16(2), authenticator: hex(bytes.subarray(4, 20))});
  if (result.length < 20 || result.length > 4096) return fail(`Invalid RADIUS length ${result.length}`);
  if (result.length > bytes.length) return fail('Truncated RADIUS packet');
  // Octets past the declared length are padding.
  for (let offset = 20; offset < result.length;) {
    if (offset + 2 > result.length) return fail('Truncated RADIUS attribute header');
    const type = bytes[offset], length = bytes[offset + 1];
    const [name, format] = attributes[type] ?? [`Unknown attribute ${type}`, 'octets'];
    if (length < 2 || offset + length > result.length) return fail(`Invalid RADIUS ${name} attribute length ${length}`);
    const data = bytes.subarray(offset + 2, offset + length), at = offset + 2;
    const attribute = {type, name, length};
    if (format === 'text') attribute.value = decoder.decode(data);
    else if (format === 'integer' && data.length === 4) {
      attribute.value = view.getUint32(at);
      const label = enums[type]?.[attribute.value];
      if (label) attribute.valueName = label;
    } else if (format === 'ipv4' && data.length === 4) attribute.value = Array.from(data).join('.');
    else if (format === 'ipv6' && data.length === 16) attribute.value = ipv6(data);
    else if (format === 'ipv6prefix' && data.length >= 2 && data[1] <= 128 && data.length - 2 >= Math.ceil(data[1] / 8)) {
      attribute.value = `${ipv6(data.subarray(2))}/${data[1]}`;
    } else if (format !== 'hidden') {
      attribute.value = hex(data);
      if (type === 26 && data.length >= 4) attribute.vendorId = view.getUint32(at);
    }
    result.attributes.push(attribute);
    offset += length;
  }
  const value = type => {
    const attribute = result.attributes.find(a => a.type === type);
    return attribute?.valueName ?? attribute?.value;
  };
  const parts = [`${result.codeName} id=${result.identifier}`];
  const status = value(40), user = value(1), address = value(8), reply = value(18);
  if (status !== undefined) parts.push(String(status));
  if (user !== undefined) parts.push(`User-Name "${user}"`);
  if (address !== undefined) parts.push(`Framed-IP ${address}`);
  if (reply !== undefined) parts.push(`"${reply}"`);
  result.info = parts.join(' ');
  return result;
}

export default {
  name: 'radius',
  probe: (bytes, packet) => packet.protocol === 'UDP' &&
    (radiusPorts.includes(packet.sport) || radiusPorts.includes(packet.dport)) ? 100 : 0,
  dissect: dissectRadius,
};
