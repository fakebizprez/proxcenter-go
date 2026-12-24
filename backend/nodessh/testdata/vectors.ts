// Writes vectors.json with what the Node functions return. Run it from
// legacy/frontend: DATABASE_URL=postgresql://unused bun run ../../backend/nodessh/testdata/vectors.ts
import { createCipheriv, createHash, createHmac, generateKeyPairSync } from 'node:crypto'
import { writeFileSync } from 'node:fs'
import { join } from 'node:path'

const lib = join(import.meta.dir, '../../../legacy/frontend/src/lib')
const { utils } = await import(join(lib, '../../node_modules/ssh2'))
const c = await import(`${lib}/ssh/nodeCommands`)
const s = await import(`${lib}/ssh/sudo`)
const v = await import(`${lib}/ssh/validate`)
const e = await import(`${lib}/ssh/node-endpoint-core`)
const h = await import(`${lib}/ssh/host-key-store`)
const x = await import(`${lib}/ssh/exec`)
const t = await import(`${lib}/ssh/verify-node-target`)
const b = await import(`${lib}/ssh/barrier`)
const ip = await import(`${lib}/net/ip`)
const m = await import(`${lib}/proxmox/resolveManagementIp`)

const attempt = (f: (raw: unknown) => string, raw: string) => {
  try { return { in: raw, out: f(raw) } } catch (err) { return { in: raw, error: (err as Error).message } }
}
const each = <T>(values: string[], f: (v: string) => T) => values.map(value => ({ in: value, out: f(value) }))

const names = ['pve1', 'node-01', 'proxmox.example.com', 'a', 'node_alpha', 'a' + 'b'.repeat(62), 'a' + 'b'.repeat(63), '', '-node', '.node', '_node',
  'node;ls', 'node$(id)', 'node|cat', 'node&whoami', 'node`id`', 'node\nls', 'node ls', 'node\n', "n'x", 'n"x', 'n\\x', 'a/b', 'storage/../etc', 'vmbr0', 'eth0.100', 'n<x>', 'é', '\u2028', '\u0000sudo\u0000', '\u0001\t\u007f']
const ids = ['100', '1', '999999999', '1000000000', '99999999999999999999', '0', '0100', '-1', '', '100.5', '1e3', '100; rm -rf /', '$(whoami)', '100 200', '100abc', '100\n', ' 100', '１００']
const paths = ['/', '/var/lib/vz', '/etc/pve/qemu-server/100.conf', '/a/../b', '/' + 'a'.repeat(4095), '/' + 'a'.repeat(4096), 'var', './x', '', "/tmp/'; rm -rf /; '", '/tmp/$(id)', '/tmp/a b', '/tmp/a\n']
const words = ['', 'plain', "it's", "'", "''", `a'b'c "d" $(id) \`id\` \\ ; | & > <`, 'line\nbreak', '-rf']
const addresses = ['10.42.0.250', '192.168.1.1', 'pve1', 'pve1.lab.example', 'bastion-01.example.net.', '2001:db8::1', 'fe80::1', '::ffff:10.0.0.1', '  10.0.0.1  ', '', '   ',
  '10.42.0.250 evil', 'ssh://10.42.0.250', '10.42.0.250/24', 'root@10.42.0.250', '10.42.0.250:2222', '$(id)', 'a..b', '-pve1', 'pve1-', '256.1.1.1', '2001:db8:::1', '1:2:3:4:5:6:7:8:9',
  'host name', 'pve1;reboot', '::', '::1', '1::2::3', 'a'.repeat(63), 'a'.repeat(64), ('a'.repeat(60) + '.').repeat(4) + 'abcdefghi', ('a'.repeat(60) + '.').repeat(4) + 'abcdefghij', '01.2.3.4', '1.2.3', 'a_b']
const urls = ['https://10.0.0.1:8006', 'https://PVE.example.com:8006/x', 'https://[fd00::1]:8006', 'pve1:8006', '10.0.0.1:8006', '10.0.0.1', 'fd00::1', '[fd00::1]:22', '[fd00::1]', '', ' pve2 ', 'not a url', 'https://u:p@h.lab:1/']
const ips = ['10.0.0.1', '172.15.0.1', '172.16.0.1', '172.32.0.1', '192.168.4.4', '100.64.0.1', '100.128.0.1', '127.0.0.1', '169.254.1.1', '0.0.0.0', '8.8.8.8', '203.0.113.10', '::1', '::', 'ff02::1', 'fe80::1%eth0', 'fd00::1', '[fd00::1]', '2001:db8::1',
  '::ffff:10.0.0.5', '::ffff:0a00:0005', '::FFFF:8.8.8.8', 'pve1', '', '10.0.0.256', '010.0.0.1', ' 10.0.0.1 ']
const networks = [
  [], [{ iface: 'lo', address: '127.0.0.1' }],
  [{ iface: 'eno1', address: '10.0.0.2' }, { iface: 'vmbr0', address: '10.0.0.3' }, { iface: 'mgmt', address: '10.0.0.4', gateway: '10.0.0.1' }],
  [{ iface: 'eno1', address: '10.0.0.2' }, { iface: 'vmbr1', address: '10.0.0.5' }, { iface: 'vmbr0', address: '10.0.0.3' }],
  [{ iface: 'vmbr0.4000', address: '10.9.0.2' }, { iface: 'vmbr1', address: '10.0.0.5' }],
  [{ iface: 'vmbr0.4000', address: '10.9.0.2' }, { iface: 'x', type: 'OVSBridge', address: '10.0.0.6' }],
  [{ iface: 'vmbr0.4000', address: '10.9.0.2' }, { iface: 'y', address: '10.0.0.6', gateway6: 'fe80::1' }],
  [{ iface: 'vmbr0.4000', address: '10.9.0.2' }],
]
const endpoints: [string, number][] = [[' PVE1.Lab ', 22], ['[FE80::1]', 2222], ['10.0.0.1', 0], ['10.0.0.1', -4], ['  ', 22], ['fd00::1', 22]]
const wire = (algo: string, rest: string) => { const n = Buffer.alloc(4); n.writeUInt32BE(algo.length); return Buffer.concat([n, Buffer.from(algo + rest)]) }
const keys = [wire('ssh-ed25519', 'payload'), wire('ssh-rsa', 'x'), Buffer.from([0, 0]), Buffer.from([0, 0, 0, 99, 1]), Buffer.from([0, 0, 0, 0, 1])]
const targets = ['10.42.0.2:6343', '[fd00::2]:6343', 'collector.lab:6343', '', "10.0.0.1:6343'; id", 'a b']
const quoted = [{ id: 'q', profile: 'node-ops', path: '/usr/bin/x', args: '^x$', usedBy: 'Q', example: `target="x"  it's`, refused: `$(id) 'z` }, { id: 'none', profile: 'node-ops', path: '/usr/bin/y', args: '^$', usedBy: 'N' }]
const outputs = [
  'PXC_SUDO_VERSION:none', 'PXC_SUDO_VERSION:Sudo version 1.9.16p2\nPXC_SUDO_NORIGHTS', '', 'PXC_SUDO_VERSION:\nPXC_RULE:ui-guest-unlock:yes',
  'PXC_SUDO_VERSION:Sudo version 1.9.5p2\nPXC_RULE:ui-guest-unlock:no', 'PXC_SUDO_VERSION:Sudo version 1.9.10\r\nPXC_RULE:ui-guest-unlock:yes', 'PXC_SUDO_VERSION:Sudo version 1.10.0', 'PXC_SUDO_VERSION:Sudo 11.9.16 x 1.2.3', 'PXC_SUDO_VERSION:odd',
  'PXC_SUDO_VERSION:Sudo version 1.9.16p2\nPXC_RULE:ui-guest-unlock:yes\nPXC_RULE:ui-ceph-host-flag:na\nPXC_RULE:ui-ceph-osd-create:no\nPXC_RULE:pxc-migrations:no\nPXC_OPEN:ui-sflow-configure\nPXC_OPEN:pxc-env-keep',
  'PXC_SUDO_VERSION:Sudo version 1.9.16p2\nPXC_OPEN:ui-sflow-configure\nPXC_OPEN:pxc-env-keep\nPXC_RULE:pxc-migrations:yes',
]
const reasons = [undefined, '  ', 'connect ETIMEDOUT 10.0.0.5:22', 'All configured authentication methods failed', 'SSH connection timeout (30s)']
const refusals = [[null, 'no-operation'], ['nope', 'unknown-operation'], ['guest.unlock', 'shape']]
const marked = `${s.asRoot('qm unlock 100')} && ${s.asRoot('pct unlock 101')}`

// A PuTTY key (version 2) that ssh2 opens, clear and encrypted.
const field = (data: Buffer) => { const n = Buffer.alloc(4); n.writeUInt32BE(data.length); return Buffer.concat([n, data]) }
const int = (text: string) => { const d = Buffer.from(text, 'base64url'); return field(d[0] & 0x80 ? Buffer.concat([Buffer.from([0]), d]) : d) }
const sha1 = (...parts: (Buffer | string)[]) => { const hash = createHash('sha1'); for (const p of parts) hash.update(p); return hash.digest() }
const jwk = generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey.export({ format: 'jwk' }) as Record<string, string>
const lines = (d: Buffer) => { const l = d.toString('base64').match(/.{1,64}/g)!; return `${l.length}\r\n${l.join('\r\n')}` }
function ppk(passphrase: string) {
  const type = 'ssh-rsa', cipher = passphrase ? 'aes256-cbc' : 'none', comment = 'test key'
  const pub = Buffer.concat([field(Buffer.from(type)), int(jwk.e), int(jwk.n)])
  let priv = Buffer.concat([int(jwk.d), int(jwk.p), int(jwk.q), int(jwk.qi)])
  if (passphrase) priv = Buffer.concat([priv, sha1(priv).subarray(0, (16 - priv.length % 16) % 16)])
  const mac = createHmac('sha1', sha1('putty-private-key-file-mac-key', passphrase)).update(Buffer.concat([type, cipher, comment].map(p => field(Buffer.from(p))).concat(field(pub), field(priv)))).digest('hex')
  if (passphrase) {
    const key = Buffer.concat([sha1(Buffer.from([0, 0, 0, 0]), passphrase), sha1(Buffer.from([0, 0, 0, 1]), passphrase)]).subarray(0, 32)
    const enc = createCipheriv('aes-256-cbc', key, Buffer.alloc(16)).setAutoPadding(false)
    priv = Buffer.concat([enc.update(priv), enc.final()])
  }
  const text = `PuTTY-User-Key-File-2: ${type}\r\nEncryption: ${cipher}\r\nComment: ${comment}\r\nPublic-Lines: ${lines(pub)}\r\nPrivate-Lines: ${lines(priv)}\r\nPrivate-MAC: ${mac}\r\n`
  const parsed = utils.parseKey(text, passphrase || undefined)
  if (parsed instanceof Error) throw parsed
  return { text, passphrase, public: parsed.getPublicSSH().toString('base64') }
}
const keyError = (text: string, passphrase?: string) => { const r = utils.parseKey(text, passphrase); return r instanceof Error ? r.message : '' }
const locked = ppk('ppk-pass')

const vectors = {
  ppk: [ppk(''), locked],
  ppkErrors: [['', locked.text], ['wrong', locked.text], ['', ppk('').text.replace('test key', 'other')]].map(([passphrase, text]) => ({ passphrase, text, out: keyError(text, passphrase || undefined) })),
  constants: { hwmon: c.HWMON_COMMAND, sshfs: c.SSHFS_CHECK_COMMAND, hostname: c.HOSTNAME_COMMAND, shortHostname: c.SHORT_HOSTNAME_COMMAND, echoOk: c.ECHO_OK_COMMAND,
    reboot: c.REBOOT_COMMAND, upgrade: c.upgradeStartCommand(false), upgradeReboot: c.upgradeStartCommand(true), upgradeStatus: c.upgradeStatusCommand() },
  unlock: ['100', '999999999'].flatMap(id => ['qemu', 'lxc'].map(kind => ({ kind, id, out: c.guestUnlockCommand(kind, id) }))),
  screenshot: each(['100', '4321'], c.screenshotCommand),
  maintenance: ['pve1', 'node.example.com'].flatMap(node => [true, false].map(enable => ({ node, enable, out: c.haMaintenanceCommand(enable, node) }))),
  vmid: ids.map(i => attempt(v.assertVmid, i)), node: names.map(n => attempt(v.assertNodeName, n)), storage: names.map(n => attempt(v.assertStorageName, n)),
  bridge: names.map(n => attempt(v.assertBridgeName, n)), path: paths.map(p => attempt(v.assertAbsPath, p)),
  quote: each(words, x.shellEscape),
  sudo: { marked, account: s.resolveSudo(marked, true), root: s.resolveSudo(marked, false), wrapped: each(words, w => `sudo sh -c ${x.shellEscape(w)}`) },
  sudoRules: targets.map(target => { const rules = s.pinSFlowCollector(s.FRONTEND_SUDO_RULES, target); return { target, pinned: rules !== s.FRONTEND_SUDO_RULES, rules, check: s.buildSudoCheckCommand(rules) } }),
  quotedRules: quoted, quotedCheck: s.buildSudoCheckCommand(quoted), emptyCheck: s.buildSudoCheckCommand([]),
  sudoOutput: each(outputs, o => s.parseSudoCheck(o, s.FRONTEND_SUDO_RULES)),
  pveProfiles: s.sudoProfilesFor('pve'), pbsProfiles: s.sudoProfilesFor('pbs'),
  sudoRefusals: ['sudo: a password is required', 'sudo: a terminal is required to read the password', 'sudo: sorry, user bob is not allowed to execute', 'sorry'].flatMap(error => [true, false].map(wrapped => ({ error, wrapped, out: x.explainSudoRefusal({ success: false, error }, wrapped).error }))),
  address: each(addresses, e.isSshAddress), hostname: each(urls, ip.extractHostname), privateIP: each(ips, ip.isPrivateIp),
  networks: networks.map(n => ({ in: n, out: m.resolveManagementIp(n) ?? '' })),
  endpoint: endpoints.map(([host, port]) => ({ host, port, out: h.hostKeyEndpoint(host, port), text: e.formatSshEndpoint({ host, port }) })),
  keys: keys.map(k => ({ in: k.toString('base64'), type: h.readKeyType(k), fingerprint: h.hostKeyFingerprint(k), hex: createHash('sha256').update(k).digest('hex') })),
  hostKeyMessages: ['mismatch', 'unconfirmed'].map(state => ({ state, out: h.hostKeyRefusalMessage({ endpoint: 'pve1:22', keyType: 'ssh-ed25519', fingerprint: 'SHA256:x', state }) })),
  targetErrors: ['10.0.0.5', '203.0.113.9', 'fd00::1'].flatMap(host => reasons.map(reason => ({ host, reason: reason ?? '', out: t.sshTargetError('pve1', { host, port: 22 }, reason) }))),
  refusals: refusals.map(([op, reason]) => ({ op: op ?? '', reason, out: b.refusalResult({ op, reason } as any) })),
}
// The rules hold no function, so Go embeds them as they are.
writeFileSync(join(import.meta.dir, '../sudo-rules.json'), JSON.stringify(s.FRONTEND_SUDO_RULES, null, 1) + '\n')
writeFileSync(join(import.meta.dir, 'vectors.json'), JSON.stringify(vectors, null, 1) + '\n')
process.exit(0)
