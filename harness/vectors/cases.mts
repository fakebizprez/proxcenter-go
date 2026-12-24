// Helpers for the vectors.mts scripts.

// parse turns a zod schema into a check of one value.
export const parse = (schema: any) => (v: unknown) => {
  let r
  try { r = schema.safeParse(v) } catch { return { threw: true } }
  return r.success ? { value: r.data } : { issues: r.error.issues }
}

const odd = [null, true, 0, 1.5, -1, 1e17, -1e17, 1e300, '', ' ', 'x', 'x'.repeat(65), '\u00a0é😀\u2028', [], [1], ['a', 'b'], ['', 7, null], {}, { a: 1 }]
export const cases: [string, unknown][] = []

// vary adds a value, everything odd in its place, and the value with each field
// missing, odd, or one of more.
export const vary = (kind: string, base: Record<string, unknown>, more: Record<string, unknown[]> = {}) => {
  for (const v of [base, ...odd]) cases.push([kind, v])
  for (const f of Object.keys(base)) {
    const { [f]: _, ...rest } = base
    cases.push([kind, rest])
    for (const v of [...odd, ...(more[f] ?? [])]) cases.push([kind, { ...base, [f]: v }])
  }
}

// print writes what the checks make of the cases, one to a line.
export const print = (checks: Record<string, (v: any) => unknown>) =>
  console.log('[\n' + cases.map(([kind, input]) => JSON.stringify({ kind, input, output: checks[kind](input) })).join(',\n') + '\n]')
