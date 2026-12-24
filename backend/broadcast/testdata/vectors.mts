// Prints what the schema of Node makes of the cases below.
import { cases, parse, print, vary } from '../../../harness/vectors/cases.mts'

const { broadcastMessageSchema } = await import(`${process.cwd()}/src/lib/schemas.ts`)

const day = '2026-05-01T10:00:00.000Z'
vary('broadcast', { message: ' Hi ', bgColor: '#a1b2c3', fgColor: '#FFFFFF', dismissible: false, enabled: false, startsAt: day, endsAt: '2026-05-02T10:00:00.000Z', targetKind: 'roles', targetIds: ['a'] }, {
  message: ['x'.repeat(500), 'x'.repeat(501), '😀'.repeat(250), '😀'.repeat(251)], bgColor: ['#fff', '#a1b2c3\n', 'red'],
  startsAt: ['2026-02-30', '2026-02-30T00:00:00Z', '2026-05-02T10:00:00.000Z', '2026-05-03', '2026-04-01T10:00', '2026-04-01T10:00:00.5Z', '2026-04-01T10:00+02:00', '2026-05-01T23:00:00-05:00', '2026-13-01', '2026-01-32', '2026-04', '2026', 'soon', '2026-04-01T24:00:00Z', '2026-04-01T10:00:00.123456Z', '2026-04-01T25:00'],
  endsAt: ['2026-05-01T10:00:00.000Z', '2026-05-01T10:00:00.001Z', '2026-02-30'], targetKind: ['all', 'tenants', 'users'], targetIds: [['a', 'a'], [' ']] })
cases.push(['broadcast', { message: 'x', bgColor: '#000000', fgColor: '#ffffff', targetKind: 'all', targetIds: ['a'], extra: 1 }], ['broadcast', { message: '', bgColor: 1, targetKind: 'x' }])

print({ broadcast: parse(broadcastMessageSchema) })
